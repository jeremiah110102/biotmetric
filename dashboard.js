import { auth, functions } from "./firebase-config.js";
import { onAuthStateChanged, signOut } from "https://www.gstatic.com/firebasejs/10.12.2/firebase-auth.js";
import { httpsCallable } from "https://www.gstatic.com/firebasejs/10.12.2/firebase-functions.js";
import { startRegistration } from "https://esm.sh/@simplewebauthn/browser@10.0.0";

const userEmailEl = document.getElementById("user-email");
const logoutBtn = document.getElementById("logout-btn");
const enableBiometricBtn = document.getElementById("enable-biometric-btn");
const errorMsg = document.getElementById("error-msg");
const infoMsg = document.getElementById("info-msg");

// Guard this page: bounce back to login if not authenticated
onAuthStateChanged(auth, (user) => {
  if (!user) {
    window.location.href = "index.html";
  } else {
    userEmailEl.textContent = user.email;
  }
});

logoutBtn.addEventListener("click", async () => {
  await signOut(auth);
  window.location.href = "index.html";
});

enableBiometricBtn.addEventListener("click", async () => {
  clearMessages();
  enableBiometricBtn.disabled = true;
  enableBiometricBtn.textContent = "Follow the prompt...";

  try {
    const getRegOptions = httpsCallable(functions, "generateRegistrationOptions");
    const { data: options } = await getRegOptions();

    // Triggers the OS biometric enrollment prompt
    const attestationResponse = await startRegistration(options);

    const verify = httpsCallable(functions, "verifyRegistration");
    await verify({ attestationResponse });

    showInfo("Biometric login is now enabled for this device.");
  } catch (err) {
    if (err.name === "NotAllowedError") {
      showError("Biometric enrollment was cancelled or timed out.");
    } else {
      showError(err.message || "Could not enable biometric login.");
    }
  } finally {
    enableBiometricBtn.disabled = false;
    enableBiometricBtn.innerHTML = '<span class="fingerprint-icon">🫆</span> Enable Face / Touch ID login';
  }
});

function showError(msg) {
  errorMsg.textContent = msg;
  errorMsg.classList.add("show");
}

function showInfo(msg) {
  infoMsg.textContent = msg;
  infoMsg.classList.add("show");
}

function clearMessages() {
  errorMsg.textContent = "";
  errorMsg.classList.remove("show");
  infoMsg.textContent = "";
  infoMsg.classList.remove("show");
}
