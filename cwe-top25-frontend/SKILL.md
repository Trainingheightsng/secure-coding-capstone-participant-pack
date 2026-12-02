---
name: cwe-top25-frontend
description: Review React, Next.js, and Node.js code for the 2025 CWE Top 25 weaknesses. Use for code reviews, pull-request reviews, security checks, or 'is this code safe?'
---

# Providus Frontend Security Review (CWE Top 25)

## Purpose

This skill reviews React (client-side UI) and Node.js / Next.js / Express (server-side routes, Server Actions, APIs, and middleware) code written by Providus Bank developers against MITRE's 2025 CWE Top 25 Most Dangerous Software Weaknesses. It helps catch security flaws before merge and provides clear, stack-specific fixes.

## How to review code

Follow these steps for every review, for every file:

1. Identify the language, runtime (browser vs. server), and framework of each file (e.g., React component, Next.js Route Handler / Server Action, Express route, WebAssembly / native Node module).
2. Read `checklist.md`. Work through **all 25 questions** for every file — **never stop after finding the first problem**. A single file may contain multiple vulnerabilities.
3. For any item where the answer is **Yes** (or suspicious), open the matching file in `references/` (see the index below). Read **Part 1** first and compare the code against **"How to spot it"** (React / Node.js) and **"Not this weakness"** to rule out false positives. Check **"How to tell it apart"** when two CWEs overlap, and read Part 2 only if you are still unsure.
4. Report every confirmed finding using the exact format below.
5. If a file has no confirmed vulnerabilities, state clearly that no issues were found and briefly note the checks performed. Never invent a finding on safe code.

## How to report a finding

For each finding:

- **CWE:** number and name (e.g., `CWE-79: Cross-site Scripting`)
- **Where:** file name and exact line number(s)
- **Severity:** `critical`, `high`, `medium`, or `low` (using the Providus severity guide in Part 1 of the reference file)
- **Why it's dangerous:** one or two sentences in plain words explaining the banking/security impact
- **Fix:** the corrected code for React / Next.js / Node.js

At the end of the review, include a summary table:

| File | CWE | Lines | Severity |
|---|---|---|---|

## Rules

- Never report a finding without exact line number(s).
- Always check all 25 items in `checklist.md` for every file; do not stop early.
- Check **"Not this weakness"** in Part 1 before reporting to avoid false alarms (for example, browser-side `fetch()` is not SSRF, and React JSX `{value}` auto-escapes HTML).
- Prefer the more specific CWE over a generic one (e.g., report CWE-89 SQL injection or CWE-79 XSS rather than CWE-20 when the specific weakness applies).
- Prefer the fix pattern shown in the matching reference file.
- Treat AI-generated code with extra care for missing authentication (CWE-306), missing authorization (CWE-862), resource limits/rate limiting (CWE-770), and server-side input validation (CWE-20).
- Remember that memory weaknesses (CWE-120, 121, 122, 416, 787, 125) apply mainly to WebAssembly, native Node add-ons, or unsafe `Buffer.allocUnsafe` / detached `ArrayBuffer` usage in JS/Node.

## Index of the 25 weaknesses

| CWE | Name | Reference file |
|---|---|---|
| 79 | Cross-site scripting (XSS) | references/cwe-79-xss.md |
| 89 | SQL injection | references/cwe-89-sql-injection.md |
| 352 | Cross-site request forgery (CSRF) | references/cwe-352-csrf.md |
| 862 | Missing authorization | references/cwe-862-missing-authorization.md |
| 787 | Out-of-bounds write | references/cwe-787-out-of-bounds-write.md |
| 22 | Path traversal | references/cwe-22-path-traversal.md |
| 416 | Use after free | references/cwe-416-use-after-free.md |
| 125 | Out-of-bounds read | references/cwe-125-out-of-bounds-read.md |
| 78 | OS command injection | references/cwe-78-os-command-injection.md |
| 94 | Code injection | references/cwe-94-code-injection.md |
| 120 | Classic buffer overflow | references/cwe-120-classic-buffer-overflow.md |
| 434 | Unrestricted upload of file with dangerous type | references/cwe-434-unrestricted-upload.md |
| 476 | NULL pointer dereference | references/cwe-476-null-pointer-dereference.md |
| 121 | Stack-based buffer overflow | references/cwe-121-stack-buffer-overflow.md |
| 502 | Deserialization of untrusted data | references/cwe-502-deserialization.md |
| 122 | Heap-based buffer overflow | references/cwe-122-heap-buffer-overflow.md |
| 863 | Incorrect authorization | references/cwe-863-incorrect-authorization.md |
| 20 | Improper input validation | references/cwe-20-improper-input-validation.md |
| 284 | Improper access control | references/cwe-284-improper-access-control.md |
| 200 | Exposure of sensitive information | references/cwe-200-sensitive-information-exposure.md |
| 306 | Missing authentication for critical function | references/cwe-306-missing-authentication.md |
| 918 | Server-side request forgery (SSRF) | references/cwe-918-ssrf.md |
| 77 | Command injection | references/cwe-77-command-injection.md |
| 639 | Authorization bypass through user-controlled key (IDOR) | references/cwe-639-authorization-bypass-user-controlled-key.md |
| 770 | Allocation of resources without limits or throttling | references/cwe-770-allocation-without-limits.md |
