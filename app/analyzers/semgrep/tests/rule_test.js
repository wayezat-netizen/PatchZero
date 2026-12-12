const cp = require("child_process");

// ruleid: patchzero.js.hardcoded-secret
const JWT_SECRET = "super-insecure-jwt-secret";

function runBad(el, userExpr, cmd) {
  // ruleid: patchzero.js.eval-injection
  eval(userExpr);
  // ruleid: patchzero.js.dom-xss-innerhtml
  el.innerHTML = userExpr;
  // ruleid: patchzero.js.child-process-exec
  cp.exec(cmd);
}

function runOk(el, jsonInput) {
  // ok: patchzero.js.eval-injection
  const parsed = JSON.parse(jsonInput);
  // ok: patchzero.js.dom-xss-innerhtml
  el.textContent = parsed.name;
  // ok: patchzero.js.child-process-exec
  cp.execFile("echo", [parsed.name]);
}
