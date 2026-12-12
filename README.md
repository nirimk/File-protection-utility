# File Protection Utility

## Workora Cyber Security Internship – Task 4

### Project Description

The File Protection Utility is a Python command-line application that protects files using password-based encryption.

It uses **AES-256-GCM** encryption and **PBKDF2-HMAC-SHA256** to generate a secure encryption key from the user's password.

The utility allows users to lock files, unlock encrypted files, and view encrypted file information.

### Features

- Locks files using AES-256-GCM encryption.
- Uses PBKDF2-HMAC-SHA256 for password-based key generation.
- Generates a random salt and nonce for every encrypted file.
- Detects incorrect passwords and modified encrypted files.
- Prevents incomplete output files using atomic file writing.
- Displays SHA-256 hashes to verify file integrity.
- Provides a command-line interface for easy use.
- Supports file information without requiring a password.

### Technologies Used

- Python 3
- AES-256-GCM
- PBKDF2-HMAC-SHA256
- SHA-256
- Cryptography library

### Project Structure

```text
File protection utility/
│
├── filecrypt.py
├── protect.py
├── check.py
├── requirements.txt
├── README.md
│
├── data/
│   ├── payroll.csv
│   ├── passphrase.txt
│   ├── plan.txt.enc
│   ├── plan.txt.sha256
│   └── plan-changed.txt.enc
│
└── Screenshots/
    ├── file locking and unlocking.png
    ├── security test.png
    └── test results.png
```

### Installation

1. Install Python 3.10 or later.
2. Open the project folder in the terminal.
3. Create a virtual environment:

```bash
python -m venv .venv
```

4. Activate the virtual environment.

**Windows PowerShell:**

```powershell
.venv\Scripts\activate
```

5. Install the required library:

```bash
pip install -r requirements.txt
```

### How to Run

**1. Lock a file**

```bash
python protect.py lock data/payroll.csv -p data/passphrase.txt
```

**2. Unlock an encrypted file**

```bash
python protect.py unlock data/payroll.csv.enc -o unlocked.csv -p data/passphrase.txt
```

**3. View encrypted file information**

```bash
python protect.py info data/payroll.csv.enc
```

**4. Test modified file detection**

```bash
python protect.py unlock data/plan-changed.txt.enc -p data/passphrase.txt
```

**5. Test incorrect password**

```bash
python protect.py unlock data/plan.txt.enc -p wrongpassword123
```

**6. Run project checks**

```bash
python check.py
```

### Security

- AES-256-GCM provides encryption and authentication.
- PBKDF2-HMAC-SHA256 derives a 256-bit encryption key from the password.
- A random 16-byte salt and 12-byte nonce are generated for each encrypted file.
- The encrypted file header is authenticated as associated data.
- Modified encrypted files and incorrect passwords are rejected.
- SHA-256 hashes are used to verify the original and unlocked files.
- Atomic file writing helps prevent incomplete output files.

### Screenshots

**1. File Locking and Unlocking**

Shows the file being encrypted and decrypted successfully, including SHA-256 hash verification.

![File locking and unlocking](Screenshots/file%20locking%20and%20unlocking.png)

**2. Security Test**

Shows the utility rejecting modified encrypted files and incorrect passwords.

![Security test](Screenshots/security%20test.png)

**3. Test Results**

Shows the project test results.

**Result: 16/16 checks passed.**

![Test results](Screenshots/test%20results.png)

### Testing

The project was tested using the provided `check.py` test script.

**Test Result: 16/16 checks passed successfully.**

The testing verifies the file locking and unlocking process, encryption security, incorrect password handling, modified file detection, and other required functionalities.

### What I Learned

- Basics of file encryption and decryption.
- How AES-256-GCM encryption works.
- Password-based key derivation using PBKDF2.
- File integrity and authentication.
- Handling incorrect passwords and modified encrypted files.
- Working with Python command-line applications.

### Conclusion

This project demonstrates how password-based encryption can be used to protect files from unauthorized access and detect unwanted modifications.

The File Protection Utility successfully implements file encryption, decryption, integrity verification, and security checks using Python and modern cryptographic techniques.
