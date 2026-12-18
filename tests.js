/* Run with: node tests.js */
const { analyzeJob, SAMPLES } = require("./www/app.js");
let failed = 0;
function check(name, cond, detail) {
  console.log(`${cond ? "PASS" : "FAIL"}  ${name}${detail ? " — " + detail : ""}`);
  if (!cond) failed++;
}
const scam = analyzeJob(SAMPLES.scam);
const border = analyzeJob(SAMPLES.borderline);
const legit = analyzeJob(SAMPLES.legit);
console.log(`Sample scores -> scam: ${scam.score} (${scam.band.en}), borderline: ${border.score} (${border.band.en}), legit: ${legit.score} (${legit.band.en})`);

check("scam sample scores >= 75 (Almost Certainly a Scam)", scam.score >= 75, `got ${scam.score}`);
check("borderline sample scores 25-74", border.score >= 25 && border.score <= 74, `got ${border.score}`);
check("legit sample scores <= 24 (Likely Safe)", legit.score <= 24, `got ${legit.score}`);
check("ordering scam > borderline > legit", scam.score > border.score && border.score > legit.score);
check("fee signal fires on scam", scam.signals.some(s => s.id === "fee"));
check("sensitive-data signal fires on scam", scam.signals.some(s => s.id === "sensitive"));
check("company-email trust signal fires on legit", legit.signals.some(s => s.id === "companyEmail"));
check("free-email risk fires on borderline", border.signals.some(s => s.id === "freeEmail"));
check("empty input stays in range", (() => { const r = analyzeJob({ text: "" }); return r.score >= 0 && r.score <= 100; })());
check("score always clamped 0-100", [scam, border, legit].every(r => r.score >= 0 && r.score <= 100));
check("checklist is generated", scam.checklist.length >= 4 && legit.checklist.length >= 3);
check("every signal explains itself in EN + HI",
  [...scam.signals, ...legit.signals].every(s => s.title.en && s.title.hi && s.why.en && s.why.hi && s.verify.en && s.verify.hi));

if (failed) { console.error(`\n${failed} test(s) failed`); process.exit(1); }
console.log("\nAll tests passed.");
