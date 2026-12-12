# FileSecure — Presentation Guide

**Deck:** `FileSecure_Final/FileSecure_Presentation_Submission.pptx` (PDF alongside). It has 22 slides in 16:9 format, all editable.

The slides are written in full sentences, so each presenter can explain their part directly from the screen. The speaker notes are optional extras: technical detail, likely questions and demo commands.

The previous decks are backed up in `FileSecure_backups/previous_presentations/`.

**Before presenting:**

- **Course code.** The deck uses **MCSC 6003**, taken from the project documents and folder name. Confirm it against the course outline.
- **GitHub link.** None is shown, because the repository has not been published.

## Speaking order (consecutive sections)

| Slides | Presenter | Topic | Time |
|---|---|---|---|
| 1–8 | Bledar | Introduction, objectives, architecture, GUI, database and vault, audit log, code organization | ≈ 6 min |
| 9–12 | Bilgehan | Authentication, lockout and sessions, RBAC, input validation | ≈ 4 min |
| 13–18 | Dumith | Encryption, key management, workflow, integrity evidence, testing, results | ≈ 5 min |
| 19 | All three | Live demonstration (steps and owners are on the slide) | ≈ 3–4 min |
| 20 | Bilgehan | Limitations and lessons learned | ≈ 1 min |
| 21–22 | Bledar | Conclusion, contributions, references and questions | ≈ 1 min |

The total is about 20 minutes. If the limit is 15 minutes, read only the first paragraph on slides 5–8 and show demo steps 1, 3 and 4 as screenshots.

## Demo preparation

1. Run `python setup_demo.py --data-dir demo_data`. This creates `demo.admin`, `demo.user` and `demo.auditor`; type the passwords privately.
2. Log in as `demo.user`, upload `demo_samples\tamper_test.txt`, then close the app.
3. Start the app with `python main.py --data-dir demo_data`. Close personal windows and turn off notifications.
4. For step 5, close the app and run `python tools\tamper_demo.py --data-dir demo_data --file tamper_test.txt`. Then reopen the app as `demo.user` and download the file.
5. If anything fails, show the screenshots in `docs/screenshots/windows/` (08, 10, 11, 12, 14, 17, 20). Do not debug live.

## Likely professor questions

| Question | Short answer |
|---|---|
| Why hash passwords instead of encrypting them? | We only need to check a password, never read it back. Argon2id (64 MiB, t=3, p=4) makes guessing expensive. |
| Can the administrator read users' files? | No. The policy denies it, and each file key is wrapped with the owner's password-derived key. |
| Why AES-GCM, and why SHA-256 too? | GCM gives encryption and tamper detection together. SHA-256 independently checks the original content after decryption. |
| Can nonces repeat? | Each encryption uses a random 96-bit nonce, and every file also gets a new key, so reuse is very unlikely. We do not claim it is impossible. |
| Can someone edit the audit log? | Yes, but verification detects it. The log is tamper-evident, not tamper-proof, because the HMAC key is stored locally. |
| What if the audit log cannot be written? | Successful upload, download and delete stop. Failure records are best effort. |
| Why is one test skipped? | A file name with a NUL byte cannot exist on disk, so that input is tested directly against the validator. |
| What was tested on Windows? | The GUI walkthrough passed 24/24. The tests passed inside `build.bat`, but the counts were not recorded. |
| What happened to Bilgehan's original tests? | His 151 original tests were not in the combined project. We wrote supplemental tests and do not present them as his. |
| How was AI used? | Bledar's part was produced with an AI coding assistant under his direction and review. This is disclosed in the report. |
