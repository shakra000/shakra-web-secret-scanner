(function () {
  "use strict";

  var S = window.Secrets;
  var input = document.getElementById("input");
  var rows = document.getElementById("rows");
  var summary = document.getElementById("summary");
  var status = document.getElementById("status");
  var redacted = document.getElementById("redacted");
  var changes = document.getElementById("changes");
  var copyBtn = document.getElementById("copy");

  var SAMPLE = [
    "# a note I was about to paste into a chat",
    "The deploy fails on the staging box (10.0.4.21) when I run it from /home/nour/deploy.",
    "I think the key is wrong: AKIAIOSFODNN7EXAMPLE",
    "My test card 4242 4242 4242 4242 is the one that fails.",
    "Password = hunter2secret",
    "Ping me on +961 78 936 310 or nour@example.com and I will check.",
    "",
    "The error says connection refused on localhost:5432."
  ].join("\n");

  function render() {
    rows.innerHTML = "";
    changes.innerHTML = "";
    var text = input.value;

    if (!text.trim()) {
      summary.textContent = "Nothing pasted yet.";
      status.textContent = "";
      redacted.value = "";
      copyBtn.disabled = true;
      return;
    }

    var findings = S.scan(text);
    var counts = S.summarise(findings);
    copyBtn.disabled = findings.length === 0;

    if (!findings.length) {
      summary.textContent = "Nothing matched.";
      status.textContent = "No patterns I know matched. That is not a promise: see the limits below.";
      redacted.value = text;
      return;
    }

    status.textContent = "";
    summary.textContent = findings.length + " thing(s) worth a second look: " +
      counts.high + " high, " + counts.medium + " medium, " + counts.low + " low.";

    findings.forEach(function (f) {
      var row = document.createElement("div");
      row.className = "finding";

      var sev = document.createElement("span");
      sev.className = "sev " + f.severity;
      sev.textContent = f.severity.toUpperCase();

      var label = document.createElement("span");
      label.className = "flabel";
      label.textContent = f.label;

      var detail = document.createElement("span");
      detail.className = "fdetail";
      var where = document.createElement("b");
      where.textContent = "line " + f.line + " · " + f.preview;
      detail.appendChild(where);
      detail.appendChild(document.createTextNode(" " + f.why));

      row.appendChild(sev);
      row.appendChild(label);
      row.appendChild(detail);
      rows.appendChild(row);
    });

    redacted.value = S.redact(text);

    findings.forEach(function (f) {
      var li = document.createElement("li");
      li.appendChild(document.createTextNode("line " + f.line + ": " + f.label + " "));
      var code = document.createElement("code");
      code.textContent = f.preview;
      li.appendChild(code);
      li.appendChild(document.createTextNode(" became [REDACTED:" + f.id + "] — " + f.why + "."));
      changes.appendChild(li);
    });
  }

  input.addEventListener("input", render);
  document.getElementById("sample").addEventListener("click", function () {
    input.value = SAMPLE;
    render();
  });
  document.getElementById("clear").addEventListener("click", function () {
    input.value = "";
    render();
    input.focus();
  });
  copyBtn.addEventListener("click", function () {
    redacted.select();
    var done = false;
    try { done = document.execCommand("copy"); } catch (e) { done = false; }
    if (window.navigator.clipboard) {
      window.navigator.clipboard.writeText(redacted.value).then(function () {
        copyBtn.textContent = "Copied";
      }).catch(function () {});
    } else if (done) {
      copyBtn.textContent = "Copied";
    }
    setTimeout(function () { copyBtn.textContent = "Copy the redacted text"; }, 2000);
  });

  render();
})();
