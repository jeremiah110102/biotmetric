import { initializeApp } from "https://www.gstatic.com/firebasejs/10.12.2/firebase-app.js";
import { getAuth } from "https://www.gstatic.com/firebasejs/10.12.2/firebase-auth.js";
import { getFunctions } from "https://www.gstatic.com/firebasejs/10.12.2/firebase-functions.js";

const firebaseConfig = {
  apiKey: "AIzaSyAS_HPnCTeNtUzSEZfVzWbBFcN7yZ6SQYM",
  authDomain: "attendancedb-7fc74.firebaseapp.com",
  databaseURL: "https://attendancedb-7fc74-default-rtdb.firebaseio.com",
  projectId: "attendancedb-7fc74",
  storageBucket: "attendancedb-7fc74.firebasestorage.app",
  messagingSenderId: "430556980343",
  appId: "1:430556980343:web:48c20e6da57b03727ad272",
  measurementId: "G-ETRK04ZD6N",
};

export const app = initializeApp(firebaseConfig);
export const auth = getAuth(app);
export const functions = getFunctions(app);
