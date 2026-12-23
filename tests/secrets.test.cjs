const assert = require("node:assert/strict");
const S = require("../docs/secrets.js");

let pass = 0;
function t(name, fn) { fn(); pass++; console.log("ok  " + name); }

const ids = (text) => S.scan(text).map((f) => f.id);

t("finds an AWS access key with its line", () => {
  const found = S.scan("a\nb\nkey AKIAIOSFODNN7EXAMPLE here");
  assert.equal(found.length, 1);
  assert.equal(found[0].id, "aws-access-key");
  assert.equal(found[0].line, 3);
});

t("finds GitHub, OpenAI, Slack and Google keys", () => {
  assert.deepEqual(ids("ghp_abcdefghijklmnopqrstuvwx"), ["github-token"]);
  assert.deepEqual(ids("github_pat_11ABCDEFG0123456789_abcdefghijklmnop"), ["github-pat"]);
  assert.deepEqual(ids("sk-proj-abcdefghijklmnopqrstuvwxyz"), ["openai-key"]);
  assert.deepEqual(ids("xoxb-123456789012-abcdefghij"), ["slack-token"]);
  assert.deepEqual(ids("AIzaSyD-1234567890abcdefghijklmnopqrstu"), ["google-key"]);
});

t("finds a private key block", () => {
  assert.deepEqual(ids("-----BEGIN OPENSSH PRIVATE KEY-----\nabc"), ["private-key"]);
});

t("a card number must pass the Luhn check", () => {
  assert.deepEqual(ids("4242 4242 4242 4242"), ["card"]);
  assert.deepEqual(ids("4242 4242 4242 4241"), []);
});

t("a 16 digit order number that fails Luhn is not a card", () => {
  assert.deepEqual(ids("order 1234567890123456 shipped"), []);
});

t("an IBAN must pass the mod-97 check", () => {
  assert.deepEqual(ids("GB82WEST12345698765432"), ["iban"]);
  assert.deepEqual(ids("GB82WEST12345698765431"), []);
});

t("finds a password assignment and keeps only the value", () => {
  const found = S.scan("password = hunter2abc");
  assert.equal(found[0].id, "assignment");
  assert.equal(found[0].value, "hunter2abc");
});

t("finds emails, phones and home paths", () => {
  assert.deepEqual(ids("write to nour@example.com"), ["email"]);
  assert.deepEqual(ids("call +961 78 936 310"), ["phone"]);
  assert.deepEqual(ids("cd /home/nour/projects"), ["home-path"]);
  assert.deepEqual(ids("open C:\\Users\\nour\\Desktop"), ["home-path"]);
});

t("finds an internal address", () => {
  assert.deepEqual(ids("curl http://192.168.1.20:8080/health"), ["internal-host"]);
  assert.deepEqual(ids("it runs on localhost"), ["internal-host"]);
});

t("a clean paragraph finds nothing", () => {
  const text = "Yesterday I fixed the login page and wrote three tests. The price was 1,250 and the date was 2026-12-23.";
  assert.deepEqual(S.scan(text), []);
});

t("the redacted copy keeps every other character", () => {
  const text = "key AKIAIOSFODNN7EXAMPLE and mail a@b.com done";
  assert.equal(S.redact(text), "key [REDACTED:aws-access-key] and mail [REDACTED:email] done");
});

t("redacting a clean text changes nothing", () => {
  const text = "nothing to hide here";
  assert.equal(S.redact(text), text);
});

t("the higher severity wins when two rules overlap", () => {
  const found = S.scan("sk-abcdefghijklmnopqrstuvwxyz");
  assert.equal(found.length, 1);
  assert.equal(found[0].severity, "high");
});

t("summarise counts by severity", () => {
  const found = S.scan("AKIAIOSFODNN7EXAMPLE\npassword = hunter2abc\na@b.com");
  assert.deepEqual(S.summarise(found), { high: 1, medium: 1, low: 1 });
});

t("every finding says why it was flagged", () => {
  S.scan("AKIAIOSFODNN7EXAMPLE").forEach((f) => assert.ok(f.why && f.why.length > 10));
});

t("the preview hides the middle of the value", () => {
  const found = S.scan("AKIAIOSFODNN7EXAMPLE");
  assert.equal(found[0].preview, "AK…LE");
});

t("anything that is not text gives nothing", () => {
  assert.deepEqual(S.scan(null), []);
  assert.deepEqual(S.scan(""), []);
  assert.equal(S.redact(null), "");
});

console.log("\n" + pass + " checks passed");
