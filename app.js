import { auth, functions } from "./firebase-config.js";
import {
  onAuthStateChanged,
  signInWithEmailAndPassword,
  createUserWithEmailAndPassword,
  signInWithCustomToken,
} from "https://www.gstatic.com/firebasejs/10.12.2/firebase-auth.js";
import { httpsCallable } from "https://www.gstatic.com/firebasejs/10.12.2/firebase-functions.js";
import { startAuthentication } from "https://esm.sh/@simplewebauthn/browser@10.0.0";

// --- DOM elements ---
const form = document.getElementById("auth-form");
const emailInput = document.getElementById("email");
const passwordInput = document.getElementById("password");
const errorMsg = document.getElementById("error-msg");
const infoMsg = document.getElementById("info-msg");
const formTitle = document.getElementById("form-title");
const submitBtn = document.getElementById("submit-btn");
const switchLabel = document.getElementById("switch-label");
const switchLink = document.getElementById("switch-link");
const biometricBtn = document.getElementById("biometric-btn");

let mode = "login";

// Toggle between Login and Sign Up
switchLink.addEventListener("click", (e) => {
  e.preventDefault();
  mode = mode === "login" ? "signup" : "login";
  clearMessages();

  if (mode === "signup") {
    formTitle.textContent = "Sign Up";
    submitBtn.textContent = "Sign Up";
    switchLabel.textContent = "Already have an account?";
    switchLink.textContent = "Log In";
  } else {
    formTitle.textContent = "Login";
    submitBtn.textContent = "Log In";
    switchLabel.textContent = "Don't have an account?";
    switchLink.textContent = "Sign Up";
  }
});

// Password login / signup
form.addEventListener("submit", async (e) => {
  e.preventDefault();
  clearMessages();

  const email = emailInput.value.trim();
  const password = passwordInput.value;

  submitBtn.disabled = true;
  submitBtn.textContent = mode === "login" ? "Logging in..." : "Signing up...";

  try {
    if (mode === "login") {
      await signInWithEmailAndPassword(auth, email, password);
    } else {
      await createUserWithEmailAndPassword(auth, email, password);
    }
    // onAuthStateChanged below redirects once signed in
  } catch (err) {
    showError(friendlyError(err.code));
    submitBtn.disabled = false;
    submitBtn.textContent = mode === "login" ? "Log In" : "Sign Up";
  }
});

// Biometric login
biometricBtn.addEventListener("click", async () => {
  clearMessages();
  const email = emailInput.value.trim();

  if (!email) {
    showError("Type your email above first, then tap this button.");
    return;
  }

  biometricBtn.disabled = true;
  biometricBtn.textContent = "Waiting for biometric...";

  try {
    const getAuthOptions = httpsCallable(functions, "generateAuthenticationOptions");
    const { data: options } = await getAuthOptions({ email });

    // Triggers the OS biometric prompt (Face ID / Touch ID / Windows Hello / Android fingerprint)
    const assertionResponse = await startAuthentication(options);

    const verify = httpsCallable(functions, "verifyAuthentication");
    const { data: result } = await verify({ email, assertionResponse });

    await signInWithCustomToken(auth, result.token);
    // onAuthStateChanged redirects to dashboard
  } catch (err) {
    if (err.name === "NotAllowedError") {
      showError("Biometric login was cancelled or timed out.");
    } else {
      showError(err.message || "Biometric login failed.");
    }
  } finally {
    biometricBtn.disabled = false;
    biometricBtn.innerHTML = '<span class="fingerprint-icon">🫆</span> Log in with Face / Touch ID';
  }
});

// If already logged in, skip straight to the dashboard
onAuthStateChanged(auth, (user) => {
  if (user) {
    window.location.href = "dashboard.html";
  }
});

function showError(msg) {
  errorMsg.textContent = msg;
  errorMsg.classList.add("show");
}

function clearMessages() {
  errorMsg.textContent = "";
  errorMsg.classList.remove("show");
  infoMsg.textContent = "";
  infoMsg.classList.remove("show");
}

function friendlyError(code) {
  switch (code) {
    case "auth/invalid-email":
      return "That email address looks invalid.";
    case "auth/user-not-found":
      return "No account found with that email.";
    case "auth/wrong-password":
    case "auth/invalid-credential":
      return "Incorrect email or password.";
    case "auth/email-already-in-use":
      return "An account already exists with that email.";
    case "auth/weak-password":
      return "Password should be at least 6 characters.";
    default:
      return "Something went wrong. Please try again.";
  }
}
