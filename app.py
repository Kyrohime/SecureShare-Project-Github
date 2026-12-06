import os
import uuid
import sqlite3
import datetime
import bcrypt
import time
import logging
from flask import Flask, request, send_file, render_template
from apscheduler.schedulers.background import BackgroundScheduler
from cryptography.fernet import Fernet
from werkzeug.utils import secure_filename
from collections import defaultdict
from io import BytesIO
import mimetypes


# --- Логирование: app_logger пишет ТОЛЬКО в файл, werkzeug выводит в консоль как обычно ---
app_logger = logging.getLogger('secureshare')
app_logger.setLevel(logging.INFO)
app_logger.propagate = False

file_handler = logging.FileHandler('secureshare.log', encoding='utf-8')
file_handler.setFormatter(logging.Formatter('%(asctime)s - %(levelname)s - %(message)s'))
app_logger.addHandler(file_handler)

app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['MAX_CONTENT_LENGTH'] = 100 * 1024 * 1024
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# Ключ шифрования (AES-256 через Fernet)
ENCRYPTION_KEY = Fernet.generate_key()
cipher_suite = Fernet(ENCRYPTION_KEY)

# Счётчик попыток ввода пароля по IP (TC-09)
password_attempts = defaultdict(lambda: {'count': 0, 'blocked_until': 0})
MAX_ATTEMPTS = 5
BLOCK_DURATION = 900


# Инициализация БД с полем is_deleted (TC-10)
def init_db():
    conn = sqlite3.connect('secureshare.db')
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS files
                 (id INTEGER PRIMARY KEY, token TEXT UNIQUE, password_hash TEXT,
                  created_at TIMESTAMP, ttl_seconds INTEGER, download_limit INTEGER,
                  download_count INTEGER, file_path TEXT, is_deleted INTEGER DEFAULT 0)''')
    conn.commit()
    conn.close()


init_db()


# Обработчик ошибки превышения размера (TC-02)
@app.errorhandler(413)
def request_entity_too_large(error):
    return render_template(
        'error.html',
        title="Файл слишком большой",
        message="Файл превышает максимальный размер 100 МБ"
    ), 413


# --- Маршруты ---

@app.route('/')
def index():
    return render_template('upload.html')


@app.route('/upload', methods=['POST'])
def upload_file():
    if 'file' not in request.files or request.files['file'].filename == '':
        return render_template(
            'error.html', title="Ошибка", message="Файл не выбран"
        ), 400

    file = request.files['file']
    password = request.form.get('password')
    ttl = int(request.form.get('ttl', 60))
    limit = int(request.form.get('limit', 5))

    token = str(uuid.uuid4())

    password_hash = None
    if password:
        password_hash = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())

    filename = secure_filename(file.filename)
    file_path = os.path.join(
        app.config['UPLOAD_FOLDER'], f"{token}_{filename}"
    )

    file_data = file.read()
    encrypted_data = cipher_suite.encrypt(file_data)
    with open(file_path, 'wb') as f:
        f.write(encrypted_data)

    conn = sqlite3.connect('secureshare.db')
    c = conn.cursor()
    c.execute(
        "INSERT INTO files "
        "(token, password_hash, created_at, ttl_seconds, "
        "download_limit, download_count, file_path, is_deleted) "
        "VALUES (?, ?, ?, ?, ?, 0, ?, 0)",
        (token, password_hash, datetime.datetime.now(), ttl, limit, file_path)
    )
    conn.commit()
    conn.close()

    ttl_labels = {
        60: '1 минуту',
        3600: '1 час',
        86400: '1 день',
        604800: '1 неделю'
    }
    ttl_label = ttl_labels.get(ttl, f"{ttl} секунд")

    full_link = f"http://127.0.0.1:5000/d/{token}"
    app_logger.info(f"Файл загружен: {filename}, токен: {token[:8]}, TTL: {ttl}")

    return render_template(
        'success.html',
        link=full_link,
        ttl_label=ttl_label,
        limit=limit
    )


@app.route('/d/<token>', methods=['GET', 'POST'])
def download_file(token):
    client_ip = request.remote_addr

    if password_attempts[client_ip]['blocked_until'] > time.time():
        remaining = int(
            password_attempts[client_ip]['blocked_until'] - time.time()
        )
        return render_template(
            'error.html',
            title="Доступ заблокирован",
            message=f"Превышено количество попыток. "
                    f"Попробуйте через {remaining} секунд"
        ), 429

    conn = sqlite3.connect('secureshare.db')
    c = conn.cursor()
    c.execute(
        "SELECT * FROM files WHERE token=? AND is_deleted=0",
        (token,)
    )
    file_record = c.fetchone()
    conn.close()

    if not file_record:
        return render_template(
            'error.html',
            title="Файл недоступен",
            message="Файл не найден или срок его хранения истёк"
        ), 404

    (fid, db_token, password_hash, created_at,
     ttl, limit, count, file_path, is_deleted) = file_record

    created_dt = datetime.datetime.fromisoformat(created_at)
    if datetime.datetime.now() > created_dt + datetime.timedelta(seconds=ttl):
        delete_file(fid, file_path)
        return render_template(
            'error.html',
            title="Файл недоступен",
            message="Файл недоступен. Срок жизни истёк"
        ), 404

    if count >= limit:
        delete_file(fid, file_path)
        return render_template(
            'error.html',
            title="Файл недоступен",
            message="Лимит скачиваний достигнут"
        ), 404

    if password_hash:
        if request.method == 'GET':
            return render_template(
                'password.html', token=token, error=None
            )
        elif request.method == 'POST':
            input_password = request.form.get('password', '').encode('utf-8')
            if not bcrypt.checkpw(input_password, password_hash):
                password_attempts[client_ip]['count'] += 1
                app_logger.warning(
                    f"Неверный пароль для токена {token[:8]} с IP {client_ip}"
                )

                if password_attempts[client_ip]['count'] >= MAX_ATTEMPTS:
                    password_attempts[client_ip]['blocked_until'] = (
                        time.time() + BLOCK_DURATION
                    )
                    return render_template(
                        'error.html',
                        title="Доступ заблокирован",
                        message="Превышено количество попыток. "
                                "Попробуйте через 15 минут"
                    ), 429

                return render_template(
                    'password.html',
                    token=token,
                    error="Неверный пароль"
                ), 401
    elif request.method == 'GET':
        return render_template('download.html', token=token)

    conn = sqlite3.connect('secureshare.db')
    c = conn.cursor()
    c.execute(
        "UPDATE files SET download_count = download_count + 1 WHERE id=?",
        (fid,)
    )
    conn.commit()
    conn.close()

    with open(file_path, 'rb') as f:
        encrypted_data = f.read()
    decrypted_data = cipher_suite.decrypt(encrypted_data)

    original_filename = os.path.basename(file_path).split('_', 1)[1]
    mimetype = mimetypes.guess_type(original_filename)[0]
    if mimetype is None:
        mimetype = 'application/octet-stream'

    app_logger.info(f"Файл скачан: {original_filename}, токен: {token[:8]}")

    return send_file(
        BytesIO(decrypted_data),
        as_attachment=True,
        download_name=original_filename,
        mimetype=mimetype
    )


# --- Вспомогательные функции ---


def delete_file(fid, file_path):
    if os.path.exists(file_path):
        os.remove(file_path)
    conn = sqlite3.connect('secureshare.db')
    c = conn.cursor()
    c.execute("UPDATE files SET is_deleted = 1 WHERE id=?", (fid,))
    conn.commit()
    conn.close()
    app_logger.info(f"Файл {fid} удалён (is_deleted=1)")


def cleanup_expired_files():
    conn = sqlite3.connect('secureshare.db')
    c = conn.cursor()
    c.execute(
        "SELECT id, file_path, created_at, ttl_seconds "
        "FROM files WHERE is_deleted=0"
    )
    records = c.fetchall()

    for record in records:
        fid, file_path, created_at, ttl = record
        created_dt = datetime.datetime.fromisoformat(created_at)
        if datetime.datetime.now() > created_dt + datetime.timedelta(seconds=ttl):
            delete_file(fid, file_path)
    conn.close()


scheduler = BackgroundScheduler()
scheduler.add_job(func=cleanup_expired_files, trigger="interval", minutes=5)
scheduler.start()


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)