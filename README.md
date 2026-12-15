 Task 5 - Login Attempt Control System

A secure Python login system that stops brute-force attacks. After 3 wrong passwords, account locks for 5 minutes.

 Features

- **Secure Password Storage:** Passwords never saved as plain text. Only salted hash saved using PBKDF2HMAC (SHA-256, 600,000 iterations)
- **Brute-Force Protection:** 3 wrong attempts = Account locked for 5 minutes
- **Lock Enforcement:** Correct password during lock time is also refused
- **Auto Unlock:** After 5 minutes, login works again
- **No Username Leaking:** Unknown user and wrong password show SAME error
- **Logging:** Every login attempt saved in login_attempts.log

 How To Run

```bash
python login_system.py
