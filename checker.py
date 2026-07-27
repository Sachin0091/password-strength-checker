"""Password Strength Checker

Scores a password on length, character variety, and common-password/pattern
checks, then prints a strength rating with concrete feedback.
"""
import argparse
import getpass
import re
import sys

COMMON_PASSWORDS = {
    "password", "123456", "123456789", "qwerty", "abc123", "password1",
    "111111", "12345678", "letmein", "iloveyou", "admin", "welcome",
    "monkey", "dragon", "football", "123123", "000000", "trustno1",
}

RATINGS = ["Very Weak", "Weak", "Fair", "Strong", "Very Strong"]


def score_password(password: str) -> tuple[int, list[str]]:
    score = 0
    feedback = []

    if len(password) >= 12:
        score += 2
    elif len(password) >= 8:
        score += 1
    else:
        feedback.append("Use at least 8 characters (12+ recommended).")

    checks = [
        (r"[a-z]", "Add lowercase letters."),
        (r"[A-Z]", "Add uppercase letters."),
        (r"[0-9]", "Add numbers."),
        (r"[^a-zA-Z0-9]", "Add special characters (e.g. !@#$%)."),
    ]
    for pattern, hint in checks:
        if re.search(pattern, password):
            score += 1
        else:
            feedback.append(hint)

    if password.lower() in COMMON_PASSWORDS:
        score = 0
        feedback.append("This is one of the most commonly leaked passwords — avoid it entirely.")

    if re.search(r"(.)\1{2,}", password):
        score -= 1
        feedback.append("Avoid repeating the same character 3+ times in a row.")

    if re.search(r"(0123|1234|2345|3456|4567|5678|6789|abcd|bcde|cdef)", password.lower()):
        score -= 1
        feedback.append("Avoid sequential characters (e.g. 1234, abcd).")

    score = max(0, min(score, len(RATINGS) - 1))
    return score, feedback


def main():
    parser = argparse.ArgumentParser(description="Check the strength of a password.")
    parser.add_argument("password", nargs="?", help="Password to check (omit to be prompted securely)")
    args = parser.parse_args()

    password = args.password or getpass.getpass("Enter password to check: ")
    if not password:
        print("No password provided.", file=sys.stderr)
        sys.exit(1)

    score, feedback = score_password(password)
    bar = "█" * (score + 1) + "░" * (len(RATINGS) - 1 - score)

    print(f"\nStrength: {RATINGS[score]}  [{bar}]")
    if feedback:
        print("\nSuggestions:")
        for tip in feedback:
            print(f"  - {tip}")
    else:
        print("\nNo issues found. Great password!")


if __name__ == "__main__":
    main()
