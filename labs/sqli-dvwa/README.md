# SQL Injection - DVWA

## Summary
Exploited SQL injection in DVWA's "User ID" lookup across all four security
levels. The app builds a SQL query by concatenating user input directly into the
query string, so crafted input changes what the query *means* — letting me read
data the form was never meant to return (every user, their password hashes, and
database metadata). Demonstrated both manual exploitation and automated
exploitation with sqlmap, then cracked the recovered MD5 hashes.

## Lab setup
- **Attacker + target:** Kali Linux 2026.3 VM (KVM/QEMU on an Ubuntu host)
- **Target app:** DVWA, installed via the Kali `dvwa` package, started with
  `sudo dvwa-start` (serves at `http://127.0.0.1:42001/`)
- **Login:** `admin` / `password`
- Security level set per section via the **DVWA Security** menu
- All testing performed against my own isolated VM.

### Environment fix (gotcha worth documenting)
On this hardened Kali host, DVWA pages threw **HTTP 500** with
`mprotect() failed [13] Permission denied` in `/var/log/apache2/error.log`. Cause:
PHP's **PCRE JIT** compiler needs memory that is writable-then-executable, which
the kernel's W^X ("write XOR execute") hardening refuses. Fix — disable PCRE JIT:
`echo "pcre.jit=0" | sudo tee -a /etc/php/8.4/apache2/php.ini` then
`sudo systemctl restart apache2`. Use `| sudo tee -a`, not `>>` (with `>>` the
shell does the write as your user and /etc denies it). A neat real-world example
of an exploit mitigation (W^X) breaking legitimate software.

## Low
Input is a plain text box, concatenated straight into the query:
`SELECT first_name, last_name FROM users WHERE user_id = '$id'`

- Confirm injection (always-true, returns every row): `1' OR '1'='1`
- Dump credentials via UNION (2 columns): `1' UNION SELECT user, password FROM users -- -`
- Fingerprint the DB: `1' UNION SELECT @@version, database() -- -`

Note: in PHP 8.4, mysqli throws a fatal exception on a SQL error, so an
unbalanced quote like `1'` returns HTTP 500 instead of a tidy error — that 500
itself confirms injectability.

## Medium
Input becomes a dropdown, submitted by POST, run through
mysqli_real_escape_string(). The flaw: the id is treated as a number and is NOT
quoted in the query, so no quote is needed and escaping does nothing.

Automated with sqlmap (POST form, so use --data and the authenticated cookie):
`sqlmap -u "http://127.0.0.1:42001/vulnerabilities/sqli/" --data="id=1&Submit=Submit" --cookie="PHPSESSID=<your_session>; security=medium" --batch -D dvwa -T users --dump`

sqlmap confirmed the POST id parameter vulnerable via boolean-based blind,
time-based blind (SLEEP(5)), and a 2-column UNION, then dumped the users table.

Lesson: escaping is not a fix. The value still reaches the query as code because
it isn't quoted. Blocklist-style defenses keep failing.

## High
Input moves to a separate popup window; the value is stored in a session
variable and read back by the main page, to break automated tooling. But there is
no real input validation, so it's fully injectable by hand. In the popup:
`1' OR '1'='1` and `1' UNION SELECT user, password FROM users -- -` both returned
the full credential dump.

Lesson: this is security through obscurity — hiding the attack surface rather than
fixing the bug. It stops casual scanners, not a human who understands the app.

## Impossible (the correct fix)
Uses a prepared statement with a bound parameter and casts the id to an integer,
so input can never change the query structure. The same payloads return nothing —
there is no injection to perform. This is the real fix.

## Recovered credentials (and cracking them)
The dumped password column holds unsalted MD5 hashes:

| User | Password |
|------|----------|
| admin | password |
| gordonb | abc123 |
| 1337 | charley |
| pablo | letmein |
| smithy | password |

admin and smithy share a hash → identical passwords, the giveaway of unsalted
hashing. Crack with John or hashcat against rockyou:
`john --format=raw-md5 --wordlist=/usr/share/wordlists/rockyou.txt hashes.txt`

Why it cracks instantly: MD5 is fast and unsalted, so an attacker hashes a whole
wordlist once and matches at billions of guesses/sec. The fix is a slow, salted
hash — bcrypt / scrypt / Argon2.

## Why SQL injection works
The query is built by string concatenation, so input is parsed as part of the SQL
command, not as data. A quote ends the string literal and everything after it is
parsed as SQL. UNION SELECT bolts on a second result set; `-- -` comments out the
rest. Blind variants leak data even when no result is shown, via true/false
responses or deliberate delays.

## The fix
Use parameterized queries / prepared statements so input is always data, never
code. Layer on: least-privilege DB account, input validation / type casting,
salted slow password hashing (bcrypt/Argon2), and generic error messages.

## Security+ ties
Injection is a core Security+ attack type and #3 on the OWASP Top 10. Maps to the
input validation and secure coding objectives. Contrasts security through
obscurity (High) with a real control (Impossible). Password storage: salting + key
stretching vs fast unsalted hashes.

## Lesson
Escaping, hiding inputs, and moving the attack surface are not fixes. The only
real defense is separating code from data with prepared statements, backed by
least privilege, validation, and proper password hashing.
