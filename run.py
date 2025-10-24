#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Скрипт для запуску безпечної системи управління обліковими записами
"""

import os
import sys
from app import app, db

def main():
    """Головна функція запуску"""
    print("🚀 Запуск безпечної системи управління обліковими записами...")
    
    with app.app_context():
        # Створюємо таблиці бази даних
        db.create_all()
        print("✅ База даних ініціалізована")
        
        # Перевіряємо, чи існує адміністратор
        from app import User
        admin = User.query.filter_by(username='admin').first()
        if not admin:
            print("⚠️  Адміністратор не знайдено!")
            print("📝 Запустіть: python create_admin.py")
            print("🔑 Або створіть адміністратора через веб-інтерфейс")
        else:
            print("✅ Адміністратор знайдено")
    
    print("🌐 Сервер запускається на http://localhost:5001")
    print("📧 Налаштуйте email в .env файлі для повної функціональності")
    print("🔒 Система готова до використання!")
    
    # Запускаємо сервер
    app.run(debug=True, host='0.0.0.0', port=5001)

if __name__ == '__main__':
    main()
