(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.Secrets = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  var SEVERITY_RANK = { high: 3, medium: 2, low: 1 };

  var RULES = [
    { id: "private-key", label: "private key block", severity: "high",
      re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/g,
      why: "a private key was pasted; whoever has it can act as you" },
    { id: "aws-access-key", label: "AWS access key", severity: "high",
      re: /\bAKIA[0-9A-Z]{16}\b/g,
      why: "AWS access key IDs start with AKIA followed by 16 capitals" },
    { id: "github-token", label: "GitHub token", severity: "high",
      re: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g,
      why: "GitHub tokens start with gh, then the kind, then an underscore" },
    { id: "github-pat", label: "GitHub fine-grained token", severity: "high",
      re: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
      why: "GitHub fine-grained tokens start with github_pat_" },
    { id: "openai-key", label: "OpenAI-style API key", severity: "high",
      re: /\bsk-[A-Za-z0-9_-]{20,}\b/g,
      why: "keys that start with sk- are the shape most AI services use" },
    { id: "slack-token", label: "Slack token", severity: "high",
      re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
      why: "Slack tokens start with xox, then a letter for the kind" },
    { id: "google-key", label: "Google API key", severity: "high",
      re: /\bAIza[0-9A-Za-z_-]{35}\b/g,
      why: "Google API keys start with AIza and are 39 characters long" },
    { id: "jwt", label: "JSON web token", severity: "medium",
      re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
      why: "three dot-separated blocks starting with eyJ is a signed token" },
    { id: "assignment", label: "secret-looking assignment", severity: "medium",
      re: /\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\b\s*[:=]\s*["']?([^\s"',;]{6,})/gi,
      why: "the word before the equals sign says this is a password, key or token" },
    { id: "email", label: "email address", severity: "low",
      re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
      why: "an email address is personal data; a chat service keeps what you paste" },
    { id: "home-path", label: "path with a username", severity: "low",
      re: /(?:\/home\/|\/Users\/|[A-Za-z]:\\Users\\)([A-Za-z0-9._-]+)/g,
      why: "the folder name after home or Users is usually a person's name" },
    { id: "internal-host", label: "internal address", severity: "low",
      re: /\b(?:localhost|127\.0\.0\.1|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|[A-Za-z0-9-]+\.internal)\b/g,
      why: "an internal address describes your network, not something a chatbot needs" }
  ];

  function luhn(digits) {
    var sum = 0;
    var double = false;
    for (var i = digits.length - 1; i >= 0; i--) {
      var d = digits.charCodeAt(i) - 48;
      if (double) {
        d *= 2;
        if (d > 9) d -= 9;
      }
      sum += d;
      double = !double;
    }
    return sum % 10 === 0;
  }

  function ibanOk(value) {
    var s = value.replace(/\s+/g, "").toUpperCase();
    if (!/^[A-Z]{2}[0-9]{2}[A-Z0-9]{10,30}$/.test(s)) return false;
    var moved = s.slice(4) + s.slice(0, 4);
    var digits = "";
    for (var i = 0; i < moved.length; i++) {
      var c = moved.charAt(i);
      digits += /[0-9]/.test(c) ? c : String(c.charCodeAt(0) - 55);
    }
    var rest = 0;
    for (var j = 0; j < digits.length; j++) rest = (rest * 10 + (digits.charCodeAt(j) - 48)) % 97;
    return rest === 1;
  }

  function lineOf(text, index) {
    var n = 1;
    for (var i = 0; i < index && i < text.length; i++) if (text.charAt(i) === "\n") n++;
    return n;
  }

  function collect(text) {
    var found = [];

    RULES.forEach(function (rule) {
      var re = new RegExp(rule.re.source, rule.re.flags);
      var m;
      while ((m = re.exec(text)) !== null) {
        var start = m.index;
        var value = m[0];
        if (rule.id === "assignment") {
          var inner = m[1] || "";
          start = m.index + m[0].lastIndexOf(inner);
          value = inner;
        }
        found.push({
          id: rule.id, label: rule.label, severity: rule.severity, why: rule.why,
          start: start, end: start + value.length, value: value
        });
        if (m[0].length === 0) re.lastIndex++;
      }
    });

    var cardRe = /\b(?:\d[ -]?){12,18}\d\b/g;
    var card;
    while ((card = cardRe.exec(text)) !== null) {
      var digits = card[0].replace(/[^0-9]/g, "");
      if (digits.length >= 13 && digits.length <= 19 && luhn(digits)) {
        found.push({
          id: "card", label: "card number", severity: "high",
          why: "these digits pass the Luhn check that real card numbers pass",
          start: card.index, end: card.index + card[0].length, value: card[0]
        });
      }
    }

    var ibanRe = /\b[A-Z]{2}[0-9]{2}[A-Z0-9]{10,30}\b/g;
    var iban;
    while ((iban = ibanRe.exec(text)) !== null) {
      if (ibanOk(iban[0])) {
        found.push({
          id: "iban", label: "IBAN", severity: "high",
          why: "this passes the IBAN checksum, so it is a real bank account number",
          start: iban.index, end: iban.index + iban[0].length, value: iban[0]
        });
      }
    }

    var phoneRes = [
      /\+\d{1,3}[ -]?\d{2,4}[ -]?\d{3,4}[ -]?\d{2,4}/g,
      /\(\d{2,4}\)[ -]?\d{3,4}[ -]?\d{3,4}/g
    ];
    phoneRes.forEach(function (re) {
      var phone;
      while ((phone = re.exec(text)) !== null) {
        var pd = phone[0].replace(/[^0-9]/g, "");
        if (pd.length >= 8 && pd.length <= 15) {
          found.push({
            id: "phone", label: "phone number", severity: "low",
            why: "a number written with a country code or brackets is usually a phone",
            start: phone.index, end: phone.index + phone[0].length, value: phone[0]
          });
        }
        if (phone[0].length === 0) re.lastIndex++;
      }
    });

    return found;
  }

  function dedupe(matches) {
    var sorted = matches.slice().sort(function (a, b) {
      var s = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
      if (s !== 0) return s;
      return (b.end - b.start) - (a.end - a.start);
    });
    var kept = [];
    sorted.forEach(function (m) {
      var clash = kept.some(function (k) { return m.start < k.end && k.start < m.end; });
      if (!clash) kept.push(m);
    });
    return kept.sort(function (a, b) { return a.start - b.start; });
  }

  function scan(text) {
    if (typeof text !== "string" || !text) return [];
    var kept = dedupe(collect(text));
    return kept.map(function (m) {
      return {
        id: m.id, label: m.label, severity: m.severity, why: m.why,
        line: lineOf(text, m.start),
        value: m.value,
        preview: m.value.length > 4
          ? m.value.slice(0, 2) + "…" + m.value.slice(-2)
          : "…"
      };
    });
  }

  function redact(text) {
    if (typeof text !== "string" || !text) return "";
    var kept = dedupe(collect(text));
    var out = "";
    var last = 0;
    kept.forEach(function (m) {
      out += text.slice(last, m.start) + "[REDACTED:" + m.id + "]";
      last = m.end;
    });
    out += text.slice(last);
    return out;
  }

  function summarise(findings) {
    var counts = { high: 0, medium: 0, low: 0 };
    findings.forEach(function (f) { counts[f.severity]++; });
    return counts;
  }

  return { scan: scan, redact: redact, summarise: summarise, luhn: luhn, ibanOk: ibanOk, RULES: RULES };
});
