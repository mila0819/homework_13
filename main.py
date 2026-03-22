import requests
import os
from dotenv import load_dotenv

load_dotenv()
API_KEY = os.getenv("API_KEY")

# Хэш от одного из широо известных образцов wannacry
infected_file_hash = 'ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa'

# Хэш файла ДЗ 13.pdf
clean_file_hash = '386cd3bf41f3e53f8b3fb96943d66f6e58f74734456b2f5dfc8afe8e6d496f15'

def vt_check(hash):
    if not API_KEY:
        raise ValueError("API ключ не найден! Задайте переменную окружения VT_API_KEY.")

    url = f"https://www.virustotal.com/api/v3/files/{hash}"

    headers = {
        "x-apikey": API_KEY
    }

    response = requests.get(url, headers=headers)

    if response.status_code == 200:
        data = response.json()
        stats = data["data"]["attributes"]["last_analysis_stats"]

        shortened_hash = f"{hash[:8]}...{hash[-8:]}"

        print(f"Статистика сканирования файла {shortened_hash}:")
        print(f"Вредоносных детектов: {stats['malicious']}")
        print(f"Подозрительных: {stats['suspicious']}")
        print(f"Безопасных: {stats['harmless']}")
        print(f"Неопределенных: {stats['undetected']}")
    else:
        print(f"Ошибка: {response.status_code}")
        print(response.text)

if __name__ == "__main__":
    vt_check(clean_file_hash)
    vt_check(infected_file_hash)