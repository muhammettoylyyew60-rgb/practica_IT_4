from iam import check_password, generate_password
from store import load_json


def check_table():
    policy = {"min_length": 10, "min_classes": 3}
    login = "a.serikov"
    cases = [
        ("qwerty", ["LENGTH", "CLASSES", "COMMON"]),
        ("Summer24", ["LENGTH"]),
        ("summer2024", ["CLASSES"]),
        ("Summer2024", []),
        ("Serikov2024!", ["LOGIN"]),
        ("P@ssw0rd", ["LENGTH", "COMMON"]),
        ("ALMATYCITY1", ["CLASSES"]),
        ("Kz#Almaty_77", []),
    ]

    print("Проверка восьми паролей из таблицы")
    all_passed = True
    for password, expected in cases:
        actual = check_password(password, login, policy)
        if actual == expected:
            print(f"OK  {password:<14} {actual}")
        else:
            print(f"НЕ СОВПАДАЕТ  {password}: получено {actual}, ожидалось {expected}")
            all_passed = False
    return all_passed


def check_generated():
    policy = load_json("config.json")["password_policy"]
    login = "x.test"
    total = 1000
    violations_count = 0
    example = ""

    for index in range(total):
        password = generate_password(policy)
        if index == 0:
            example = password
        if check_password(password, login, policy):
            violations_count += 1

    print()
    print(f"Политика варианта: {policy}")
    print(f"Пример пароля: {example}")
    print(f"Паролей с нарушениями: {violations_count} из {total}")
    return violations_count == 0


if __name__ == "__main__":
    table_passed = check_table()
    generated_passed = check_generated()
    raise SystemExit(0 if table_passed and generated_passed else 1)