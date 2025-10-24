#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Скрипт для створення адміністратора системи
"""

import os
import sys
from werkzeug.security import generate_password_hash
from app import app, db, User

def create_admin():
    """Створює адміністратора системи"""
    with app.app_context():
        # Перевіряємо, чи існує адміністратор
        admin = User.query.filter_by(username='admin').first()
        if admin:
            print("Адміністратор вже існує!")
            return
        
        # Створюємо адміністратора
        admin = User(
            username='admin',
            email='admin@example.com',
            password_hash=generate_password_hash('admin123!'),
            is_active=True
        )
        
        db.session.add(admin)
        db.session.commit()
        
        print("✅ Адміністратор створено успішно!")
        print("📧 Email: admin@example.com")
        print("🔑 Пароль: admin123!")
        print("⚠️  ЗМІНІТЬ ПАРОЛЬ ПІСЛЯ ПЕРШОГО ВХОДУ!")

if __name__ == '__main__':
    create_admin()


