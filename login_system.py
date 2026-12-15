
import hashlib
import hmac
import os
import json
import time
from datetime import datetime

USERS_FILE = "users.json"
LOG_FILE = "login_attempts.log"

# Task lo 5 mins = 300 seconds
# Testing kosam 30 pettukoni test chesi, malli 300 cheyyi
LOCK_DURATION = 300  
MAX_ATTEMPTS = 3

def log_attempt(username, success):
    status = "SUCCESS" if success else "FAILURE"
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(LOG_FILE, "a") as f:
        f.write(f"[{now}] User: {username} | Result: {status}\n")

def load_users():
    if not os.path.exists(USERS_FILE):
        return {}
    with open(USERS_FILE, "r") as f:
        return json.load(f)

def save_users(users):
    with open(USERS_FILE, "w") as f:
        json.dump(users, f, indent=4)

def hash_password(password, salt):
    # PBKDF2 with SHA-256, 600,000 iterations
    return hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 600000).hex()

def register(username, password):
    users = load_users()
    if username in users:
        print("User already exists!")
        return
    salt = os.urandom(16)
    password_hash = hash_password(password, salt)
    users[username] = {
        "salt": salt.hex(),
        "hash": password_hash,
        "failed_attempts": 0,
        "locked_until": 0
    }
    save_users(users)
    print(f"[SUCCESS] User '{username}' registered!")

def login(username, password):
    users = load_users()
    # Rule 4: Unknown user ki kuda same message - username undho ledho cheppakudadu
    generic_msg = "[ERROR] Invalid username or password."

    if username not in users:
        log_attempt(username, False)
        print(generic_msg)
        return

    user = users[username]
    now = time.time()

    # Check if locked
    if user["locked_until"] > now:
        remaining = int(user["locked_until"] - now)
        mins = remaining // 60
        secs = remaining % 60
        print(f"[LOCKED] Account locked! Try again after {mins} min {secs} sec.")
        log_attempt(username, False)
        return

    # If lock time over, reset
    if user["locked_until"] != 0 and user["locked_until"] <= now:
        user["failed_attempts"] = 0
        user["locked_until"] = 0

    salt = bytes.fromhex(user["salt"])
    entered_hash = hash_password(password, salt)

    # Secure compare
    if hmac.compare_digest(entered_hash, user["hash"]):
        print(f"[SUCCESS] Welcome {username}! Login successful.")
        user["failed_attempts"] = 0
        user["locked_until"] = 0
        log_attempt(username, True)
    else:
        user["failed_attempts"] += 1
        log_attempt(username, False)
        if user["failed_attempts"] >= MAX_ATTEMPTS:
            user["locked_until"] = now + LOCK_DURATION
            print(f"[LOCKED] 3 wrong attempts! Account locked for 5 minutes.")
        else:
            print(generic_msg)
            print(f"Attempts left: {MAX_ATTEMPTS - user['failed_attempts']}")

    save_users(users)

if __name__ == "__main__":
    print("=== Login Attempt Control System ===")
    print("1. Register\n2. Login\n3. Exit")
    while True:
        choice = input("\nChoose (1/2/3): ").strip()
        if choice == "1":
            u = input("New Username: ")
            p = input("New Password: ")
            register(u, p)
        elif choice == "2":
            u = input("Username: ")
            p = input("Password: ")
            login(u, p)
        elif choice == "3":
            break
        else:
            print("Invalid choice!")