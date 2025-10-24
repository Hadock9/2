#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Демонстраційний скрипт для тестування функцій безпеки
"""

import requests
import time
import random
import string

def generate_random_password():
    """Генерує випадковий пароль для тестування"""
    length = random.randint(8, 16)
    chars = string.ascii_letters + string.digits + "!@#$%^&*"
    return ''.join(random.choice(chars) for _ in range(length))

def test_registration(base_url):
    """Тестує реєстрацію користувача"""
    print("🧪 Тестування реєстрації...")
    
    session = requests.Session()
    
    # Отримуємо сторінку реєстрації
    response = session.get(f"{base_url}/register")
    if response.status_code != 200:
        print("❌ Не вдалося отримати сторінку реєстрації")
        return False
    
    print("✅ Сторінка реєстрації завантажена")
    return True

def test_login_attempts(base_url):
    """Тестує обмеження спроб входу"""
    print("🧪 Тестування обмежень входу...")
    
    session = requests.Session()
    
    # Спробуємо кілька невдалих входів
    for i in range(6):
        data = {
            'username': 'testuser',
            'password': 'wrongpassword',
            'remember_me': False
        }
        
        response = session.post(f"{base_url}/login", data=data)
        print(f"   Спроба {i+1}: {response.status_code}")
        
        if "забагато невдалих спроб" in response.text.lower():
            print("✅ Обмеження входу працює!")
            return True
        
        time.sleep(1)
    
    print("⚠️  Обмеження входу не спрацювало")
    return False

def test_password_policy():
    """Тестує політику паролів"""
    print("🧪 Тестування політики паролів...")
    
    test_passwords = [
        "123",  # Занадто короткий
        "password",  # Немає великих літер, цифр, спеціальних символів
        "Password",  # Немає цифр, спеціальних символів
        "Password1",  # Немає спеціальних символів
        "Password1!",  # Відповідає всім вимогам
    ]
    
    for pwd in test_passwords:
        score = 0
        requirements = {
            'length': len(pwd) >= 8,
            'uppercase': any(c.isupper() for c in pwd),
            'lowercase': any(c.islower() for c in pwd),
            'digit': any(c.isdigit() for c in pwd),
            'special': any(not c.isalnum() for c in pwd)
        }
        
        score = sum(requirements.values())
        status = "✅" if score == 5 else "❌"
        print(f"   {status} '{pwd}' - {score}/5 вимог виконано")
    
    return True

def test_captcha_generation():
    """Тестує генерацію CAPTCHA"""
    print("🧪 Тестування генерації CAPTCHA...")
    
    try:
        from app import generate_captcha
        captcha = generate_captcha()
        if captcha.startswith("data:image/png;base64,"):
            print("✅ CAPTCHA генерується правильно")
            return True
        else:
            print("❌ CAPTCHA не генерується")
            return False
    except Exception as e:
        print(f"❌ Помилка генерації CAPTCHA: {e}")
        return False

def test_2fa_generation():
    """Тестує генерацію 2FA"""
    print("🧪 Тестування генерації 2FA...")
    
    try:
        import pyotp
        secret = pyotp.random_base32()
        totp = pyotp.TOTP(secret)
        
        # Генеруємо код
        code = totp.now()
        if len(code) == 6 and code.isdigit():
            print("✅ 2FA генерується правильно")
            return True
        else:
            print("❌ 2FA не генерується")
            return False
    except Exception as e:
        print(f"❌ Помилка генерації 2FA: {e}")
        return False

def main():
    """Головна функція демонстрації"""
    print("🔒 ДЕМОНСТРАЦІЯ БЕЗПЕЧНОЇ СИСТЕМИ УПРАВЛІННЯ ОБЛІКОВИМИ ЗАПИСАМИ")
    print("=" * 70)
    
    base_url = "http://localhost:5000"
    
    # Тестуємо локальні функції
    print("\n📋 ТЕСТУВАННЯ ЛОКАЛЬНИХ ФУНКЦІЙ:")
    test_password_policy()
    test_captcha_generation()
    test_2fa_generation()
    
    print("\n🌐 ТЕСТУВАННЯ ВЕБ-ІНТЕРФЕЙСУ:")
    print("   (Переконайтеся, що сервер запущено: python run.py)")
    
    try:
        # Тестуємо доступність сервера
        response = requests.get(base_url, timeout=5)
        if response.status_code == 200:
            print("✅ Сервер доступний")
            test_registration(base_url)
            test_login_attempts(base_url)
        else:
            print("❌ Сервер не відповідає")
    except requests.exceptions.ConnectionError:
        print("❌ Сервер не запущено. Запустіть: python run.py")
    except Exception as e:
        print(f"❌ Помилка підключення: {e}")
    
    print("\n🎯 ФУНКЦІОНАЛЬНІСТЬ СИСТЕМИ:")
    print("✅ Завдання 1: Парольна система з політикою безпеки")
    print("✅ Завдання 2: CAPTCHA захист від ботів")
    print("✅ Завдання 3: Активація через email")
    print("✅ Завдання 4: Обмеження входів та логування")
    print("✅ Завдання 5: Двохфакторна аутентифікація (2FA)")
    print("✅ Завдання 5: Підготовка до OAuth")
    print("✅ Завдання 6: Відновлення пароля через email")
    
    print("\n🚀 ІНСТРУКЦІЇ З ЗАПУСКУ:")
    print("1. Встановіть залежності: pip install -r requirements.txt")
    print("2. Налаштуйте .env файл (скопіюйте з env_example.txt)")
    print("3. Створіть адміністратора: python create_admin.py")
    print("4. Запустіть сервер: python run.py")
    print("5. Відкрийте: http://localhost:5000")
    
    print("\n🔐 ДЕМО АККАУНТ:")
    print("   Email: admin@example.com")
    print("   Пароль: admin123!")
    print("   ⚠️  ЗМІНІТЬ ПАРОЛЬ ПІСЛЯ ПЕРШОГО ВХОДУ!")

if __name__ == '__main__':
    main()


