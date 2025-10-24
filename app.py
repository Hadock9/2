#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Безпечна система управління обліковими записами
"""

import os
import secrets
import string
import hashlib
import time
from datetime import datetime, timedelta
from flask import Flask, render_template, request, redirect, url_for, flash, session, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from flask_mail import Mail, Message
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, BooleanField, SubmitField, TextAreaField
from wtforms.validators import DataRequired, Email, Length, ValidationError, Regexp
from werkzeug.security import generate_password_hash, check_password_hash
from PIL import Image, ImageDraw, ImageFont
import io
import base64
import qrcode
import pyotp
import requests
import re
from dotenv import load_dotenv

# Завантажуємо змінні середовища
load_dotenv()

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'dev-secret-key-change-in-production')
app.config['SQLALCHEMY_DATABASE_URI'] = os.environ.get('DATABASE_URL', 'sqlite:///secure_accounts.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Налаштування email
app.config['MAIL_SERVER'] = os.environ.get('MAIL_SERVER', 'smtp.gmail.com')
app.config['MAIL_PORT'] = int(os.environ.get('MAIL_PORT', 587))
app.config['MAIL_USE_TLS'] = os.environ.get('MAIL_USE_TLS', 'true').lower() in ['true', 'on', '1']
app.config['MAIL_USERNAME'] = os.environ.get('MAIL_USERNAME', 'admin@example.com')
app.config['MAIL_PASSWORD'] = os.environ.get('MAIL_PASSWORD', 'password')
app.config['MAIL_DEFAULT_SENDER'] = os.environ.get('MAIL_DEFAULT_SENDER', 'admin@example.com')

# Режим тестування (без реальної відправки email)
TESTING_MODE = os.environ.get('TESTING_MODE', 'true').lower() in ['true', 'on', '1']

# Ініціалізація розширень
db = SQLAlchemy(app)
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'
mail = Mail(app)

# Моделі бази даних
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(120), nullable=False)
    is_active = db.Column(db.Boolean, default=False)
    activation_token = db.Column(db.String(100))
    two_factor_secret = db.Column(db.String(32))
    two_factor_enabled = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    # Зв'язки
    login_attempts = db.relationship('LoginAttempt', backref='user', lazy=True)
    password_reset_tokens = db.relationship('PasswordResetToken', backref='user', lazy=True)

class LoginAttempt(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    ip_address = db.Column(db.String(45), nullable=False)
    username = db.Column(db.String(80), nullable=False)
    success = db.Column(db.Boolean, default=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    user_agent = db.Column(db.Text)

class PasswordResetToken(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    token = db.Column(db.String(100), unique=True, nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False)
    used = db.Column(db.Boolean, default=False)

# Форми
class RegistrationForm(FlaskForm):
    username = StringField('Ім\'я користувача', validators=[DataRequired(), Length(min=3, max=20)])
    email = StringField('Email', validators=[DataRequired(), Email()])
    password = PasswordField('Пароль', validators=[DataRequired()])
    confirm_password = PasswordField('Підтвердження пароля', validators=[DataRequired()])
    captcha = StringField('CAPTCHA', validators=[DataRequired()])
    submit = SubmitField('Зареєструватися')
    
    def validate_password(self, password):
        """Валідація пароля згідно з політикою безпеки"""
        pwd = password.data
        
        if len(pwd) < 8:
            raise ValidationError('Пароль повинен містити принаймні 8 символів')
        
        if not re.search(r'[A-Z]', pwd):
            raise ValidationError('Пароль повинен містити принаймні одну велику літеру')
        
        if not re.search(r'[a-z]', pwd):
            raise ValidationError('Пароль повинен містити принаймні одну малу літеру')
        
        if not re.search(r'\d', pwd):
            raise ValidationError('Пароль повинен містити принаймні одну цифру')
        
        if not re.search(r'[^A-Za-z0-9]', pwd):
            raise ValidationError('Пароль повинен містити принаймні один спеціальний символ')
    
    def validate_confirm_password(self, confirm_password):
        if self.password.data != confirm_password.data:
            raise ValidationError('Паролі не співпадають')

class LoginForm(FlaskForm):
    username = StringField('Ім\'я користувача', validators=[DataRequired()])
    password = PasswordField('Пароль', validators=[DataRequired()])
    two_factor_code = StringField('Код 2FA (якщо увімкнено)', validators=[])
    remember_me = BooleanField('Запам\'ятати мене')
    submit = SubmitField('Увійти')

class PasswordResetForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired(), Email()])
    submit = SubmitField('Відправити запит на відновлення')

class NewPasswordForm(FlaskForm):
    password = PasswordField('Новий пароль', validators=[DataRequired()])
    confirm_password = PasswordField('Підтвердження пароля', validators=[DataRequired()])
    submit = SubmitField('Змінити пароль')
    
    def validate_password(self, password):
        """Валідація пароля згідно з політикою безпеки"""
        pwd = password.data
        
        if len(pwd) < 8:
            raise ValidationError('Пароль повинен містити принаймні 8 символів')
        
        if not re.search(r'[A-Z]', pwd):
            raise ValidationError('Пароль повинен містити принаймні одну велику літеру')
        
        if not re.search(r'[a-z]', pwd):
            raise ValidationError('Пароль повинен містити принаймні одну малу літеру')
        
        if not re.search(r'\d', pwd):
            raise ValidationError('Пароль повинен містити принаймні одну цифру')
        
        if not re.search(r'[^A-Za-z0-9]', pwd):
            raise ValidationError('Пароль повинен містити принаймні один спеціальний символ')
    
    def validate_confirm_password(self, confirm_password):
        if self.password.data != confirm_password.data:
            raise ValidationError('Паролі не співпадають')

# Утиліти
def generate_captcha():
    """Генерує CAPTCHA зображення"""
    width, height = 200, 80
    image = Image.new('RGB', (width, height), color='white')
    draw = ImageDraw.Draw(image)
    
    # Генеруємо випадковий текст
    captcha_text = ''.join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(6))
    
    # Зберігаємо в сесії
    session['captcha'] = captcha_text
    
    # Малюємо текст
    try:
        font = ImageFont.truetype("arial.ttf", 36)
    except:
        font = ImageFont.load_default()
    
    # Додаємо шум
    for _ in range(100):
        x = secrets.randbelow(width)
        y = secrets.randbelow(height)
        draw.point((x, y), fill='gray')
    
    # Малюємо лінії
    for _ in range(5):
        x1 = secrets.randbelow(width)
        y1 = secrets.randbelow(height)
        x2 = secrets.randbelow(width)
        y2 = secrets.randbelow(height)
        draw.line([(x1, y1), (x2, y2)], fill='lightgray', width=2)
    
    # Малюємо текст
    text_bbox = draw.textbbox((0, 0), captcha_text, font=font)
    text_width = text_bbox[2] - text_bbox[0]
    text_height = text_bbox[3] - text_bbox[1]
    
    x = (width - text_width) // 2
    y = (height - text_height) // 2
    
    draw.text((x, y), captcha_text, fill='black', font=font)
    
    # Конвертуємо в base64
    buffer = io.BytesIO()
    image.save(buffer, format='PNG')
    img_str = base64.b64encode(buffer.getvalue()).decode()
    
    return f"data:image/png;base64,{img_str}"

def check_login_attempts(username, ip_address):
    """Перевіряє кількість невдалих спроб входу"""
    # Перевіряємо спроби за останні 15 хвилин
    time_threshold = datetime.utcnow() - timedelta(minutes=15)
    
    failed_attempts = LoginAttempt.query.filter(
        LoginAttempt.username == username,
        LoginAttempt.ip_address == ip_address,
        LoginAttempt.success == False,
        LoginAttempt.timestamp > time_threshold
    ).count()
    
    return failed_attempts < 5  # Максимум 5 спроб за 15 хвилин

def log_login_attempt(username, ip_address, success, user_agent=None):
    """Логує спробу входу"""
    attempt = LoginAttempt(
        username=username,
        ip_address=ip_address,
        success=success,
        user_agent=user_agent
    )
    db.session.add(attempt)
    db.session.commit()

def send_activation_email(user):
    """Відправляє email для активації акаунту"""
    token = secrets.token_urlsafe(32)
    user.activation_token = token
    db.session.commit()
    
    if TESTING_MODE:
        print(f"🧪 ТЕСТОВИЙ РЕЖИМ: Email активації для {user.email}")
        print(f"🔗 Посилання активації: {url_for('activate_account', token=token, _external=True)}")
    else:
        try:
            msg = Message(
                'Активація акаунту',
                sender=app.config['MAIL_DEFAULT_SENDER'],
                recipients=[user.email]
            )
            msg.body = f'''
            Вітаємо! Для активації вашого акаунту перейдіть за посиланням:
            {url_for('activate_account', token=token, _external=True)}
            
            Якщо ви не реєструвалися в нашій системі, проігноруйте це повідомлення.
            '''
            mail.send(msg)
            print(f"✅ Email активації відправлено на {user.email}")
        except Exception as e:
            print(f"⚠️  Помилка відправки email: {e}")
            print("💡 Для повної функціональності налаштуйте email в .env файлі")

def send_password_reset_email(user):
    """Відправляє email для відновлення пароля"""
    token = secrets.token_urlsafe(32)
    expires_at = datetime.utcnow() + timedelta(hours=1)
    
    # Видаляємо старі токени
    PasswordResetToken.query.filter_by(user_id=user.id).delete()
    
    reset_token = PasswordResetToken(
        user_id=user.id,
        token=token,
        expires_at=expires_at
    )
    db.session.add(reset_token)
    db.session.commit()
    
    if TESTING_MODE:
        print(f"🧪 ТЕСТОВИЙ РЕЖИМ: Email відновлення пароля для {user.email}")
        print(f"🔗 Посилання відновлення: {url_for('reset_password', token=token, _external=True)}")
    else:
        try:
            msg = Message(
                'Відновлення пароля',
                sender=app.config['MAIL_DEFAULT_SENDER'],
                recipients=[user.email]
            )
            msg.body = f'''
            Ви запросили відновлення пароля. Для створення нового пароля перейдіть за посиланням:
            {url_for('reset_password', token=token, _external=True)}
            
            Посилання дійсне протягом 1 години.
            
            Якщо ви не запитували відновлення пароля, проігноруйте це повідомлення.
            '''
            mail.send(msg)
            print(f"✅ Email відновлення пароля відправлено на {user.email}")
        except Exception as e:
            print(f"⚠️  Помилка відправки email: {e}")
            print("💡 Для повної функціональності налаштуйте email в .env файлі")

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# Маршрути
@app.route('/')
def index():
    return render_template('index.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    form = RegistrationForm()
    
    if request.method == 'GET':
        form.captcha.data = generate_captcha()
    
    if form.validate_on_submit():
        # Перевіряємо CAPTCHA
        if form.captcha.data != session.get('captcha'):
            flash('Неправильна CAPTCHA', 'error')
            return render_template('register.html', form=form)
        
        # Перевіряємо, чи існує користувач
        if User.query.filter_by(username=form.username.data).first():
            flash('Користувач з таким ім\'ям вже існує', 'error')
            return render_template('register.html', form=form)
        
        if User.query.filter_by(email=form.email.data).first():
            flash('Користувач з таким email вже існує', 'error')
            return render_template('register.html', form=form)
        
        # Створюємо нового користувача
        user = User(
            username=form.username.data,
            email=form.email.data,
            password_hash=generate_password_hash(form.password.data)
        )
        db.session.add(user)
        db.session.commit()
        
        # Відправляємо email для активації
        send_activation_email(user)
        
        flash('Реєстрація успішна! Перевірте email для активації акаунту.', 'success')
        return redirect(url_for('login'))
    
    return render_template('register.html', form=form)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    
    form = LoginForm()
    
    if form.validate_on_submit():
        user = User.query.filter_by(username=form.username.data).first()
        ip_address = request.remote_addr
        user_agent = request.headers.get('User-Agent')
        
        # Перевіряємо обмеження на спроби входу
        if not check_login_attempts(form.username.data, ip_address):
            flash('Забагато невдалих спроб входу. Спробуйте пізніше.', 'error')
            log_login_attempt(form.username.data, ip_address, False, user_agent)
            return render_template('login.html', form=form)
        
        if user and check_password_hash(user.password_hash, form.password.data):
            if not user.is_active:
                flash('Акаунт не активований. Перевірте email.', 'error')
                log_login_attempt(form.username.data, ip_address, False, user_agent)
                return render_template('login.html', form=form)
            
            # Перевіряємо 2FA
            if user.two_factor_enabled:
                if not form.two_factor_code.data:
                    flash('Введіть код 2FA', 'error')
                    return render_template('login.html', form=form)
                
                totp = pyotp.TOTP(user.two_factor_secret)
                if not totp.verify(form.two_factor_code.data):
                    flash('Неправильний код 2FA', 'error')
                    log_login_attempt(form.username.data, ip_address, False, user_agent)
                    return render_template('login.html', form=form)
            
            login_user(user, remember=form.remember_me.data)
            log_login_attempt(form.username.data, ip_address, True, user_agent)
            flash('Успішний вхід!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Неправильне ім\'я користувача або пароль', 'error')
            log_login_attempt(form.username.data, ip_address, False, user_agent)
    
    return render_template('login.html', form=form)

@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('Ви вийшли з системи', 'info')
    return redirect(url_for('index'))

@app.route('/activate/<token>')
def activate_account(token):
    user = User.query.filter_by(activation_token=token).first()
    if user:
        user.is_active = True
        user.activation_token = None
        db.session.commit()
        flash('Акаунт успішно активовано!', 'success')
    else:
        flash('Неправильний токен активації', 'error')
    return redirect(url_for('login'))

@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    form = PasswordResetForm()
    
    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data).first()
        if user:
            send_password_reset_email(user)
        flash('Якщо акаунт з таким email існує, вам буде надіслано посилання для відновлення пароля', 'info')
        return redirect(url_for('login'))
    
    return render_template('forgot_password.html', form=form)

@app.route('/reset-password/<token>', methods=['GET', 'POST'])
def reset_password(token):
    reset_token = PasswordResetToken.query.filter_by(token=token, used=False).first()
    
    if not reset_token or reset_token.expires_at < datetime.utcnow():
        flash('Неправильний або прострочений токен', 'error')
        return redirect(url_for('login'))
    
    form = NewPasswordForm()
    
    if form.validate_on_submit():
        user = User.query.get(reset_token.user_id)
        user.password_hash = generate_password_hash(form.password.data)
        reset_token.used = True
        db.session.commit()
        
        flash('Пароль успішно змінено!', 'success')
        return redirect(url_for('login'))
    
    return render_template('reset_password.html', form=form)

@app.route('/dashboard')
@login_required
def dashboard():
    return render_template('dashboard.html')

@app.route('/profile')
@login_required
def profile():
    return render_template('profile.html')

@app.route('/setup-2fa')
@login_required
def setup_2fa():
    if current_user.two_factor_enabled:
        flash('2FA вже увімкнено', 'info')
        return redirect(url_for('profile'))
    
    # Генеруємо секрет для 2FA
    secret = pyotp.random_base32()
    current_user.two_factor_secret = secret
    db.session.commit()
    
    # Генеруємо QR код
    totp_uri = pyotp.totp.TOTP(secret).provisioning_uri(
        current_user.email,
        issuer_name="Secure Account System"
    )
    
    qr = qrcode.QRCode(version=1, box_size=10, border=5)
    qr.add_data(totp_uri)
    qr.make(fit=True)
    
    img = qr.make_image(fill_color="black", back_color="white")
    buffer = io.BytesIO()
    img.save(buffer, format='PNG')
    img_str = base64.b64encode(buffer.getvalue()).decode()
    
    return render_template('setup_2fa.html', 
                         secret=secret, 
                         qr_code=f"data:image/png;base64,{img_str}")

@app.route('/enable-2fa', methods=['POST'])
@login_required
def enable_2fa():
    code = request.form.get('code')
    if not code:
        flash('Введіть код з додатку', 'error')
        return redirect(url_for('setup_2fa'))
    
    totp = pyotp.TOTP(current_user.two_factor_secret)
    if totp.verify(code):
        current_user.two_factor_enabled = True
        db.session.commit()
        flash('2FA успішно увімкнено!', 'success')
        return redirect(url_for('profile'))
    else:
        flash('Неправильний код', 'error')
        return redirect(url_for('setup_2fa'))

@app.route('/disable-2fa', methods=['POST'])
@login_required
def disable_2fa():
    current_user.two_factor_enabled = False
    current_user.two_factor_secret = None
    db.session.commit()
    flash('2FA вимкнено', 'info')
    return redirect(url_for('profile'))

@app.route('/refresh-captcha')
def refresh_captcha():
    """Оновлює CAPTCHA зображення"""
    captcha_data = generate_captcha()
    return jsonify({'captcha': captcha_data})

@app.route('/admin/logs')
@login_required
def admin_logs():
    if current_user.username != 'admin':  # Простий перевірка адміна
        flash('Доступ заборонено', 'error')
        return redirect(url_for('dashboard'))
    
    attempts = LoginAttempt.query.order_by(LoginAttempt.timestamp.desc()).limit(100).all()
    return render_template('admin_logs.html', attempts=attempts)

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True)
