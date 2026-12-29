import re

from branding import banner

MIN_LENGTH = 8     # anything shorter is always weak
GOOD_LENGTH = 12   # strong if it also mixes at least 3 kinds of characters
LONG_LENGTH = 15   # strong without needing a mix

# a short list of passwords attackers try first
COMMON_PASSWORDS = {
    "password", "passw", "pass", "qwerty", "qwertyuiop", "asdfgh", "abc",
    "letmein", "welcome", "admin", "login", "iloveyou", "monkey", "dragon",
    "football", "baseball", "sunshine", "princess", "master", "shadow",
    "superman", "batman", "trustno", "changeme", "secret", "hello",
    "123456", "1234567", "12345678", "123456789", "1234567890",
    "111111", "000000", "123123", "654321", "1q2w3e4r", "1qaz2wsx",
}

def is_common(password):
    lowered = password.lower()
    # "passwordpassword" is just "password" repeated
    repeated = re.fullmatch(r"(.+?)\1+", lowered)
    if repeated and len(repeated[1]) > 1:
        lowered = repeated[1]
    # ignore numbers and symbols on the ends, so "Password1!" matches "password"
    word = lowered.strip("0123456789!@#$%^&*?._-")
    # undo common swaps, so "p@ssw0rd" matches "password"
    unswapped = word.translate(str.maketrans("@0$31", "aosei"))
    return any(p in COMMON_PASSWORDS for p in (lowered, word, unswapped))

def check_password(password):
    """Return the rating and a list of tips for making the password stronger."""
    if is_common(password):
        return "Weak !", ["Avoid common passwords, they are the first ones attackers guess"]
    if len(set(password)) < 5:
        return "Weak !", ["Use more different characters, repeating a few is easy to guess"]
    if len(password) < MIN_LENGTH:
        return "Weak !", [f"Use at least {MIN_LENGTH} characters, and ideally {LONG_LENGTH} or more"]

    # which kinds of characters are missing? spaces count as symbols
    missing = [tip for pattern, tip in (
        (r"[A-Z]", "Add an uppercase letter"),
        (r"[a-z]", "Add a lowercase letter"),
        (r"[0-9]", "Add a number"),
        (r"[^A-Za-z0-9]", "Add a symbol, like ! @ # $"),
    ) if not re.search(pattern, password)]

    # length matters most, so a long passphrase doesn't need every kind of character
    if len(password) >= LONG_LENGTH and not password.isdigit():
        return "STRONG !", []
    if len(password) >= GOOD_LENGTH and len(missing) <= 1:
        return "STRONG !", []

    tips = []
    if len(password) < LONG_LENGTH:
        tips.append(f"Make it longer: a few random words with {LONG_LENGTH} or more characters works well")
    return "Ehh", tips + missing

def main():
    banner("Password Checker")
    pwd = input("Enter password: ")
    rating, tips = check_password(pwd)
    print("Strength:", rating)
    if tips:
        print("To make it stronger:")
        for tip in tips:
            print(f"  - {tip}")

if __name__ == "__main__":
    main()
