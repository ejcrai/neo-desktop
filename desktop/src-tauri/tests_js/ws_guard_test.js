// The WebSocket guard of NEO Browser's tabs, run by Node: the same JavaScript the tab runs (cargo test runs this file).
globalThis.self = globalThis; globalThis.location = { href: "https://x.com/" };
const G = require(process.argv[2]);
const asked = [];
G.setAsker((h) => { asked.push(h); return h !== "rebind.example.com"; });    // NEO's answer: that name resolves to a private address
const bad = ["ws://127.0.0.1:18766/","wss://192.168.1.4/x","ws://10.0.0.1","ws://172.20.1.1/","ws://100.100.1.1/","ws://localhost:3000/",
 "wss://impresora.local/","ws://[::1]:9/","wss://[fd12::3]/","ws://169.254.169.254/","ws://[::ffff:127.0.0.1]/","ws://2130706433/","ws://0x7f.1/",
 "ws://router/","/rel","wss://rebind.example.com/socket"];
const good = ["wss://chat.example.com/socket","ws://93.184.216.34/","wss://172.32.0.1/","wss://100.128.0.1/","wss://[2606:4700::1]/"];
let f = 0;
for (const b of bad) if (!G.blocked(b, b === "/rel" ? "http://127.0.0.1/" : "https://x.com/")) { console.log("NOT BLOCKED", b); f++; }
for (const g of good) if (G.blocked(g, "https://x.com/")) { console.log("WRONGLY BLOCKED", g); f++; }
if (asked.includes("127.0.0.1") || asked.includes("localhost")) { console.log("ASKED NEO FOR A LITERAL OR LOCAL NAME"); f++; }
if (!asked.includes("rebind.example.com")) { console.log("A PUBLIC NAME WAS NOT CHECKED"); f++; }
let threw = false; try { new WebSocket("ws://127.0.0.1:1/") } catch (e) { threw = e.name === "SecurityError" }
console.log(threw ? "constructor guarded" : "CONSTRUCTOR NOT GUARDED"); if (!threw) f++;
const p = G.prelude("https://x.com/js/w.js", false);
if (!p.includes("neoGuard") || !p.includes('importScripts("https://x.com/js/w.js")') || !p.includes("__neoBase")) { console.log("WORKER PRELUDE WRONG"); f++; }
if (!G.prelude("https://x.com/m.js", true).includes('import "https://x.com/m.js"')) { console.log("MODULE PRELUDE WRONG"); f++; }
console.log(f ? "FAIL " + f : "PASS"); process.exit(f ? 1 : 0);
