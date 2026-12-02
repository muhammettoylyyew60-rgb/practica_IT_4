"""ПР. Анализ журнала входов auth_log.csv."""
 
from datetime import datetime, timedelta
 
from store import FMT, compare, load_json, read_csv
 
 
def bruteforce(log, attempts, minutes):
    """Задание 6.1. Отсортированный список IP-адресов, с которых было подряд
    attempts неудачных попыток (result = fail), и между первой и последней из
    них прошло НЕ БОЛЬШЕ minutes минут. Логин значения не имеет."""
   #  raise NotImplementedError
    failures_by_ip = {}
    for row in log:
        if row["result"] == "fail":
            timestamp = datetime.strptime(row["time"], FMT)
            failures_by_ip.setdefault(row["ip"], []).append(timestamp)

    limit = timedelta(minutes=minutes)
    detected_ips = []

    for ip, times in failures_by_ip.items():
        times.sort()
        for start_index in range(len(times) - attempts + 1):
            end_index = start_index + attempts - 1
            if times[end_index] - times[start_index] <= limit:
                detected_ips.append(ip)
                break

    return sorted(detected_ips)
 
 
def off_hours(log, start, end):
    """Задание 6.2. Успешные входы (result = success), час которых меньше start
    или больше либо равен end. Пример для 9-18: 08:59 и 18:00 - нерабочее время."""
   #  raise NotImplementedError
    result = []
    for row in log:
        if row["result"] == "success":
            hour = datetime.strptime(row["time"], FMT).hour
            if hour < start or hour >= end:
                result.append(row)

    return result
 
 
def disabled_logins(log, accounts):
    """Задание 6.3. Успешные входы в учётные записи, у которых заполнено
    disabled_at, если дата входа >= disabled_at."""
   #  raise NotImplementedError
    disabled_by_login = {
        account["login"]: datetime.fromisoformat(account["disabled_at"]).date()
        for account in accounts
        if account["disabled_at"]
    }

    result = []
    for row in log:
        if row["result"] == "success" and row["login"] in disabled_by_login:
            login_date = datetime.strptime(row["time"], FMT).date()
            if login_date >= disabled_by_login[row["login"]]:
                result.append(row)

    return result
 
 
if __name__ == "__main__":
    cfg, log, acc = (
        load_json("config.json"),
        read_csv("auth_log.csv"),
        read_csv("accounts.csv"),
    )
    bf = cfg["bruteforce"]
    compare(
        {
            "IP-адреса с подбором пароля": len(
                bruteforce(log, bf["attempts"], bf["minutes"])
            ),
            "Входы в нерабочее время": len(off_hours(log, *cfg["work_hours"])),
            "Входы в отключённые учётные записи": len(disabled_logins(log, acc)),
        }
    )
