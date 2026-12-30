# Password Strength Checker

A command-line tool that scores password strength based on length, character
variety, common-password lists, and predictable patterns (repeats, sequences).

## Features
- Scores passwords from **Very Weak** to **Very Strong**
- Flags reuse of the most common leaked passwords
- Detects repeated characters and sequential runs (`1234`, `abcd`, ...)
- Gives actionable suggestions to improve the password
- Prompts securely (hidden input) if no password is passed as an argument

## Usage
```bash
python checker.py                # securely prompts for a password
python checker.py "MyP@ssw0rd!"  # pass directly (not recommended on shared machines)
```

## Example
```
$ python checker.py "Tr0ub4dor&3xyz"

Strength: Very Strong  [█████]

No issues found. Great password!
```

## Requirements
Python 3.10+, standard library only.
