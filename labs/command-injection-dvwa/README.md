# Command Injection - DVWA

## Summary
Exploited OS command injection in DVWA's "Ping a device" form, running
arbitrary commands on the web server through an unvalidated input field.

## Payloads
- `127.0.0.1; whoami` - returned _dvwa (web service account)
- `127.0.0.1; id` - showed user/group IDs
- `127.0.0.1; cat /etc/passwd` - dumped all system accounts
- `127.0.0.1; uname -a` - kernel Linux 7.2.15, x86_64

## Why it works
User input was concatenated into a shell command with no validation.

## Defense (tested across levels)
- Low: no filtering
- Medium: strips ; and && - bypassed with &
- High: strips nearly all separators
- Impossible: validates input is a real IP (allowlist = correct fix)

## Lesson
Never pass user input to a shell. Validate against an allowlist.
