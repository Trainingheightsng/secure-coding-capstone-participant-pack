# CWE Top 25 Frontend Security Checklist (React / Next.js / Node.js)

Go through **all 25 questions** for every file under review. For any **Yes**, open the matching reference file in `references/` and read Part 1 before reporting.

## Injection
1. **CWE-79 (XSS):** Does the code render unsanitised user input via `dangerouslySetInnerHTML`, `innerHTML`/`outerHTML`/`document.write`, unvalidated `href`/`src` (`javascript:` URLs), or unescaped JSON/HTML inside a `<script>` tag?
2. **CWE-89 (SQL Injection):** Does any Node.js/Next.js route interpolate user input into raw SQL (`pool.query`, `knex.raw`, `sequelize.query`, or dynamic `ORDER BY`/filter clauses) without parameterised queries or allow-lists?
3. **CWE-78 (OS Command Injection):** Does Node.js pass user input into `child_process.exec`/`execSync` template strings or `spawn(..., { shell: true })`?
4. **CWE-77 (Command Injection):** Does Node.js pass user-controlled arguments to CLI tools (`execFile`, command builders) where injected flags like `--upload-pack=` could alter command behaviour?
5. **CWE-94 (Code Injection):** Does the code pass user-controlled or LLM-generated strings to `eval()`, `new Function()`, `vm.runInContext()`, or string-based `setTimeout()`/`setInterval()`?

## Access Control & Authentication
6. **CWE-862 (Missing Authorization):** Does the app hide admin UI/routes in React (`{isAdmin && ...}`) or check only that `req.user` exists without enforcing role/permission checks on the server?
7. **CWE-863 (Incorrect Authorization):** Does a server route trust a client-supplied role/header (e.g., `req.body.role`), or allow a user to approve their own request / bypass maker-checker rules?
8. **CWE-284 (Improper Access Control):** Are admin panels, storage buckets (S3/Firebase rules), or sensitive endpoints exposed without server-side access controls or with open CORS + credentials?
9. **CWE-639 (IDOR):** Does a Node.js/Next.js route fetch or modify a record by user-supplied ID (`findByPk(req.params.id)`) without verifying that the record belongs to the authenticated user?
10. **CWE-306 (Missing Authentication):** Is any sensitive Next.js/Express API route, Server Action, or webhook handler missing a session/JWT check or webhook signature verification?

## Input, Files & Requests
11. **CWE-20 (Improper Input Validation):** Does the code rely only on React/HTML5 checks or TypeScript casts without server-side schema validation (`zod`/`joi`/`yup`), `Number.isFinite`/range checks, or field filtering on amounts, account numbers, or inputs?
12. **CWE-22 (Path Traversal):** Does a Node.js/Next.js route build file paths from user input (`path.join`, `fs.readFile`, `res.sendFile`) without `path.resolve` + `BASE_DIR + path.sep` checks, or does React interpolate unvalidated `useParams()` into `fetch()` URL paths?
13. **CWE-434 (Dangerous File Upload):** Does an upload handler (`multer`, `formidable`, `req.formData()`) trust `<input accept>`, `file.originalname`, or `file.mimetype`, or save uploads into `public/` without magic-byte checks and random filenames?
14. **CWE-918 (SSRF):** Does a server-side Next.js/Node.js route (`fetch`, `axios`, `puppeteer`, or wildcard `images.remotePatterns: '**'`) request a user-supplied URL without an HTTPS host allow-list and `redirect: 'error'`?
15. **CWE-352 (CSRF):** Does a cookie-authenticated Express/Next.js state-changing endpoint (`POST`/`PUT`/`DELETE`, or a mutating `GET`) lack CSRF token / `Origin` verification, use `sameSite: 'none'`, or combine `credentials: true` with reflected/wildcard CORS origins?

## Memory & Buffers (WebAssembly / Native Node Add-ons)
16. **CWE-787 (Out-of-Bounds Write):** Does a WebAssembly module, native Node add-on, or `Uint8Array` view over `wasm.memory.buffer` write beyond an allocated buffer size from unchecked input?
17. **CWE-125 (Out-of-Bounds Read):** Does the code use `Buffer.allocUnsafe(n)` with user-controlled or unfilled length, or perform unchecked offset reads in WebAssembly/native add-ons?
18. **CWE-120 (Classic Buffer Overflow):** Does any C/C++ code compiled to WebAssembly or a native Node add-on copy input with `strcpy`/`memcpy` without checking buffer size?
19. **CWE-121 (Stack-Based Buffer Overflow):** Does any WebAssembly or native Node add-on copy untrusted input into a fixed-size stack array without bounds checking?
20. **CWE-122 (Heap-Based Buffer Overflow):** Does any WebAssembly or native Node add-on compute `malloc`/heap allocation sizes from unchecked input or write past a heap buffer?

## Memory, Data & Resources
21. **CWE-416 (Use After Free):** Does a WebAssembly module or native Node add-on access a pointer after `free`, or does JS code reuse a transferred/detached `ArrayBuffer`?
22. **CWE-476 (NULL Pointer Dereference):** Does the code dereference nested properties (`obj.prop.sub`) on API/request data without null/undefined checks (or use unsafe `!==` checks on `undefined`), or leave promise rejections unhandled?
23. **CWE-502 (Deserialization of Untrusted Data):** Does Node.js deserialize untrusted input using unsafe libraries (`node-serialize`, `eval` on serialized JS, or YAML loaders with custom/unsafe types)?
24. **CWE-200 (Sensitive Information Exposure):** Does the code return full database objects (`res.json(user)`), leak secrets in `NEXT_PUBLIC_`/`VITE_` client env vars, expose stack traces/verbose errors in the UI, or ship production source maps?
25. **CWE-770 (No Resource Limits / Throttling):** Are Express/Next.js routes missing body size limits (`express.json({ limit })`), rate limiting on sensitive endpoints, or bounds on loops / `Promise.all` over user-supplied arrays?
