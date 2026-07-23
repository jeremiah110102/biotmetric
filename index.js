const functions = require("firebase-functions");
const admin = require("firebase-admin");
const {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} = require("@simplewebauthn/server");

admin.initializeApp();
const db = admin.firestore();

// =====================================================================
// CONFIG — you MUST edit RP_ID to match the domain you deploy to.
// It must be the bare domain (no https://, no path), e.g:
//   "attendancedb-7fc74.web.app"        <- default Firebase Hosting domain
//   "localhost"                         <- only works for local testing
// WebAuthn will reject everything if this doesn't match the real domain.
// =====================================================================
const RP_NAME = "Attendance App";
const RP_ID = "attendancedb-7fc74.web.app";
const ORIGIN = `https://${RP_ID}`;

function toBase64url(buf) {
  return Buffer.from(buf).toString("base64url");
}

/**
 * STEP 1 of enrollment: user is already logged in (password). Generates
 * a WebAuthn "challenge" for the browser to sign with Face/Touch ID etc.
 */
exports.generateRegistrationOptions = functions.https.onCall(async (data, context) => {
  if (!context.auth) {
    throw new functions.https.HttpsError("unauthenticated", "Log in with your password first.");
  }
  const uid = context.auth.uid;
  const email = context.auth.token.email;

  const userDoc = await db.collection("users").doc(uid).get();
  const existingCreds = userDoc.exists ? userDoc.data().credentials || [] : [];

  const options = await generateRegistrationOptions({
    rpName: RP_NAME,
    rpID: RP_ID,
    userID: Buffer.from(uid),
    userName: email,
    attestationType: "none",
    excludeCredentials: existingCreds.map((c) => ({
      id: Buffer.from(c.credentialID, "base64url"),
      type: "public-key",
      transports: c.transports || [],
    })),
    authenticatorSelection: {
      residentKey: "required",
      userVerification: "required",
      authenticatorAttachment: "platform", // forces built-in fingerprint/face/Windows Hello
    },
  });

  await db.collection("users").doc(uid).set(
    { email, currentChallenge: options.challenge },
    { merge: true }
  );

  return options;
});

/**
 * STEP 2 of enrollment: verify the signed challenge and store the
 * public key so we can check future logins against it.
 */
exports.verifyRegistration = functions.https.onCall(async (data, context) => {
  if (!context.auth) {
    throw new functions.https.HttpsError("unauthenticated", "Log in with your password first.");
  }
  const uid = context.auth.uid;
  const userRef = db.collection("users").doc(uid);
  const userDoc = await userRef.get();
  const expectedChallenge = userDoc.data()?.currentChallenge;

  const verification = await verifyRegistrationResponse({
    response: data.attestationResponse,
    expectedChallenge,
    expectedOrigin: ORIGIN,
    expectedRPID: RP_ID,
  });

  if (!verification.verified || !verification.registrationInfo) {
    throw new functions.https.HttpsError("invalid-argument", "Could not verify biometric enrollment.");
  }

  const { credentialID, credentialPublicKey, counter } = verification.registrationInfo;
  const existingCreds = userDoc.data()?.credentials || [];
  existingCreds.push({
    credentialID: toBase64url(credentialID),
    publicKey: toBase64url(credentialPublicKey),
    counter,
    transports: (data.attestationResponse.response && data.attestationResponse.response.transports) || [],
  });

  await userRef.set(
    { credentials: existingCreds, currentChallenge: admin.firestore.FieldValue.delete() },
    { merge: true }
  );

  return { verified: true };
});

/**
 * STEP 1 of biometric login: user is NOT signed in yet, identified only
 * by the email they typed. Looks up their registered credentials.
 */
exports.generateAuthenticationOptions = functions.https.onCall(async (data) => {
  const email = (data.email || "").trim().toLowerCase();
  const snap = await db.collection("users").where("email", "==", email).limit(1).get();
  if (snap.empty) {
    throw new functions.https.HttpsError("not-found", "No account found, or biometrics not set up for it.");
  }
  const userDoc = snap.docs[0];
  const creds = userDoc.data().credentials || [];
  if (creds.length === 0) {
    throw new functions.https.HttpsError("not-found", "No biometrics registered for this account yet.");
  }

  const options = await generateAuthenticationOptions({
    rpID: RP_ID,
    userVerification: "required",
    allowCredentials: creds.map((c) => ({
      id: Buffer.from(c.credentialID, "base64url"),
      type: "public-key",
      transports: c.transports || [],
    })),
  });

  await userDoc.ref.set({ currentChallenge: options.challenge }, { merge: true });

  return options;
});

/**
 * STEP 2 of biometric login: verify the signed challenge, then mint a
 * Firebase custom token so the client can sign in exactly as if they'd
 * typed a password.
 */
exports.verifyAuthentication = functions.https.onCall(async (data) => {
  const email = (data.email || "").trim().toLowerCase();
  const assertionResponse = data.assertionResponse;

  const snap = await db.collection("users").where("email", "==", email).limit(1).get();
  if (snap.empty) {
    throw new functions.https.HttpsError("not-found", "Account not found.");
  }
  const userDoc = snap.docs[0];
  const userData = userDoc.data();
  const creds = userData.credentials || [];

  const matchingCred = creds.find((c) => c.credentialID === assertionResponse.id);
  if (!matchingCred) {
    throw new functions.https.HttpsError("not-found", "Credential not recognized.");
  }

  const verification = await verifyAuthenticationResponse({
    response: assertionResponse,
    expectedChallenge: userData.currentChallenge,
    expectedOrigin: ORIGIN,
    expectedRPID: RP_ID,
    authenticator: {
      credentialID: Buffer.from(matchingCred.credentialID, "base64url"),
      credentialPublicKey: Buffer.from(matchingCred.publicKey, "base64url"),
      counter: matchingCred.counter,
    },
  });

  if (!verification.verified) {
    throw new functions.https.HttpsError("permission-denied", "Biometric verification failed.");
  }

  // Replay-attack protection: bump the stored counter
  matchingCred.counter = verification.authenticationInfo.newCounter;
  await userDoc.ref.set(
    { credentials: creds, currentChallenge: admin.firestore.FieldValue.delete() },
    { merge: true }
  );

  const customToken = await admin.auth().createCustomToken(userDoc.id);
  return { token: customToken };
});
