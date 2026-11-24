// example_vulnerable.js
// CVEHunterAI Demo File — Intentionally Vulnerable JavaScript Code
// This file is for demonstration/testing purposes ONLY.
// Run: python analyzer.py example_vulnerable.js --lang js

// ── CWE-79: DOM-based XSS via innerHTML ──────────────────────────────────────
function displayMessage(userInput) {
    document.getElementById('output').innerHTML = userInput;  // VULNERABLE: XSS
}

// ── CWE-94: Code injection via eval() ────────────────────────────────────────
function runUserScript(code) {
    eval(code);  // VULNERABLE: arbitrary code execution
}

// ── CWE-79: document.write with user input ────────────────────────────────────
function renderTemplate(template) {
    document.write('<div>' + template + '</div>');   // VULNERABLE: XSS
}

// ── CWE-312: Sensitive data in localStorage ───────────────────────────────────
function storeCredentials(jwt, userId) {
    localStorage.setItem('token', jwt);             // VULNERABLE: XSS accessible
    localStorage.setItem('auth', jwt);              // VULNERABLE
    sessionStorage.setItem('password', 'temp123');  // VULNERABLE
}

// ── CWE-798: Hardcoded API keys ───────────────────────────────────────────────
const apiKey = "sk-prod-ABCDEF1234567890abcdef";   // VULNERABLE: hardcoded secret
const secretKey = "my-jwt-secret-key-12345678";    // VULNERABLE

// ── CWE-94: setTimeout with string argument (eval equivalent) ─────────────────
function delayedExec(userCommand) {
    setTimeout('console.log("' + userCommand + '")', 1000);  // VULNERABLE
}

// ── CWE-601: Open redirect ────────────────────────────────────────────────────
function redirectAfterLogin(userUrl) {
    const url = new URLSearchParams(window.location.search).get('next');
    window.location.href = url;      // VULNERABLE: open redirect
}

// ── CWE-89: SQL injection via Node.js template literal ───────────────────────
async function getUser(db, username) {
    const query = `SELECT * FROM users WHERE username = '${username}'`;  // VULNERABLE
    return await db.query(query);
}

// ── CWE-1321: Prototype pollution ─────────────────────────────────────────────
function merge(target, source) {
    Object.assign({}, source);   // Could pollute prototypes with malicious input
    for (let key in source) {
        if (key === '__proto__') continue;
        target[key] = source[key];
    }
}

// ── CWE-346: postMessage without origin check ─────────────────────────────────
window.addEventListener('message', function(event) {
    // VULNERABLE: missing event.origin check
    const command = event.data.command;
    if (command === 'redirect') {
        window.location.href = event.data.url;
    }
});

// ── React: dangerouslySetInnerHTML ────────────────────────────────────────────
// const UserProfile = ({ bio }) => (
//     <div dangerouslySetInnerHTML={{ __html: bio }} />   // VULNERABLE: XSS
// );
