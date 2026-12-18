import hmac
import json
import os
import secrets
import smtplib
import threading
import time
import urllib.request
from collections import defaultdict, deque
from datetime import date, datetime, timedelta
from email.message import EmailMessage
from urllib.parse import urlparse

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    jsonify,
    session,
    send_from_directory,
    abort,
)
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from sqlalchemy import inspect, text, func, or_, and_
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import generate_password_hash, check_password_hash

from models import db, User, Plan, Response, Message, Block, Report

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, 'instance')
AVATAR_DIR = os.path.join(INSTANCE_DIR, 'uploads', 'avatars')
os.makedirs(INSTANCE_DIR, exist_ok=True)
os.makedirs(AVATAR_DIR, exist_ok=True)


def _load_or_create_secret_key():
    env_key = os.environ.get('SECRET_KEY')
    if env_key:
        return env_key

    key_file = os.path.join(INSTANCE_DIR, '.secret_key')
    try:
        fd = os.open(key_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        new_key = secrets.token_hex(32)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(new_key)
        return new_key
    except FileExistsError:
        with open(key_file, 'r', encoding='utf-8') as f:
            existing = f.read().strip()
        if existing:
            return existing
        new_key = secrets.token_hex(32)
        with open(key_file, 'w', encoding='utf-8') as f:
            f.write(new_key)
        return new_key


DB_PATH = os.path.join(INSTANCE_DIR, 'meetplan.db').replace('\\', '/')

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
app.config['SECRET_KEY'] = _load_or_create_secret_key()
app.config['SQLALCHEMY_DATABASE_URI'] = os.environ.get('DATABASE_URL') or f'sqlite:///{DB_PATH}'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['MAX_CONTENT_LENGTH'] = 5 * 1024 * 1024
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_SECURE'] = os.environ.get('SESSION_COOKIE_SECURE') == '1'

db.init_app(app)


def _ensure_schema():
    db.create_all()
    inspector = inspect(db.engine)
    table_names = set(inspector.get_table_names())
    migrations_by_table = {
        'user': {
            'avatar_filename': 'VARCHAR(255)',
            'city': "VARCHAR(100) DEFAULT ''",
            'bio': "TEXT DEFAULT ''",
            'email': "VARCHAR(120) DEFAULT ''",
            'telegram_chat_id': "VARCHAR(64) DEFAULT ''",
            'notify_email': 'BOOLEAN DEFAULT 0',
            'notify_telegram': 'BOOLEAN DEFAULT 0',
            'is_admin': 'BOOLEAN DEFAULT 0',
        },
        'plan': {
            'city': "VARCHAR(100) DEFAULT ''",
            'max_people': 'INTEGER DEFAULT 1',
        },
        'response': {
            'author_last_read_msg_id': 'INTEGER DEFAULT 0',
            'respondent_last_read_msg_id': 'INTEGER DEFAULT 0',
            'author_met': 'BOOLEAN DEFAULT 0',
            'respondent_met': 'BOOLEAN DEFAULT 0',
        },
    }
    for table, cols in migrations_by_table.items():
        if table not in table_names:
            continue
        existing = {col['name'] for col in inspector.get_columns(table)}
        quoted_table = db.engine.dialect.identifier_preparer.quote(table)
        for col_name, col_type in cols.items():
            if col_name not in existing:
                db.session.execute(text(f'ALTER TABLE {quoted_table} ADD COLUMN {col_name} {col_type}'))
    db.session.commit()


with app.app_context():
    _ensure_schema()

login_manager = LoginManager(app)
login_manager.login_view = 'login'

CATEGORIES = ['Кофе', 'Кафе/Ресторан', 'Кино', 'Прогулка', 'Настолки', 'Выставки']

ADMIN_USERNAMES = {
    name.strip() for name in os.environ.get('ADMIN_USERS', '').split(',') if name.strip()
}

STATUS_LABELS = {
    'pending': 'Ожидает решения',
    'accepted': 'Подтверждена',
    'confirmed': 'Подтверждена',
    'rejected': 'Отклонена',
    'cancelled': 'Отменена',
}

PLAN_STATUS_LABELS = {
    'active': 'Активен',
    'filled': 'Набор закрыт',
    'cancelled': 'Отменён',
    'expired': 'Завершён',
}

_RATE_LOCK = threading.Lock()
_RATE_BUCKETS = defaultdict(deque)


def _is_rate_limited(bucket, key, limit, window_seconds):
    now = time.monotonic()
    cutoff = now - window_seconds
    full_key = f'{bucket}:{key}'
    with _RATE_LOCK:
        dq = _RATE_BUCKETS[full_key]
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= limit:
            return True
        dq.append(now)
        return False


def _client_ip():
    forwarded = request.headers.get('X-Forwarded-For', '')
    if forwarded:
        return forwarded.split(',')[0].strip()
    return request.remote_addr or 'unknown'


def _is_admin(user):
    if not user or not getattr(user, 'is_authenticated', False):
        return False
    return bool(user.is_admin or user.username in ADMIN_USERNAMES)


@login_manager.user_loader
def load_user(user_id):
    try:
        uid = int(user_id)
    except (TypeError, ValueError):
        return None
    return db.session.get(User, uid)


def get_csrf_token():
    token = session.get('_csrf_token')
    if not token:
        token = secrets.token_urlsafe(32)
        session['_csrf_token'] = token
    return token


@app.before_request
def csrf_protect():
    if request.method in ('POST', 'PUT', 'PATCH', 'DELETE'):
        expected = session.get('_csrf_token')
        provided = request.form.get('csrf_token') or request.headers.get('X-CSRFToken')
        if not expected or not provided or not hmac.compare_digest(str(expected), str(provided)):
            if request.path.startswith('/chat/') or request.is_json:
                return jsonify({'error': 'Сессия устарела. Обновите страницу.'}), 403
            return 'Ошибка проверки безопасности (CSRF). Обновите страницу и повторите.', 403


@app.errorhandler(404)
def page_not_found(_err):
    return render_template('404.html'), 404


@app.errorhandler(500)
def internal_error(_err):
    db.session.rollback()
    return render_template('500.html'), 500


@app.errorhandler(413)
def file_too_large(_err):
    flash('Файл слишком большой. Максимальный размер фото — 5 МБ.')
    return redirect(_safe_redirect_url('feed'))


def _parse_date(value):
    try:
        return datetime.strptime((value or '').strip(), '%Y-%m-%d').date()
    except ValueError:
        return None


def _parse_time(value):
    try:
        return datetime.strptime((value or '').strip(), '%H:%M').time()
    except ValueError:
        return None


def _compute_age(birth_date):
    if not birth_date:
        return None
    today = date.today()
    return today.year - birth_date.year - (
        (today.month, today.day) < (birth_date.month, birth_date.day)
    )


def _age_label(birth_date):
    age = _compute_age(birth_date)
    if age is None:
        return ''
    if 11 <= age % 100 <= 14:
        suffix = 'лет'
    elif age % 10 == 1:
        suffix = 'год'
    elif 2 <= age % 10 <= 4:
        suffix = 'года'
    else:
        suffix = 'лет'
    return f'{age} {suffix}'


def _detect_image_ext(header):
    if header.startswith(b'\xff\xd8\xff'):
        return '.jpg'
    if header.startswith(b'\x89PNG\r\n\x1a\n'):
        return '.png'
    if len(header) >= 12 and header[:4] == b'RIFF' and header[8:12] == b'WEBP':
        return '.webp'
    if header[:6] in (b'GIF87a', b'GIF89a'):
        return '.gif'
    return None


def _save_avatar(file_storage):
    if not file_storage or not file_storage.filename:
        return None, None

    stream = file_storage.stream
    stream.seek(0)
    header = stream.read(16)
    stream.seek(0)

    ext = _detect_image_ext(header)
    if not ext:
        return None, 'Поддерживаются только изображения JPG, PNG, WebP или GIF'

    try:
        from PIL import Image, ImageOps

        img = Image.open(stream)
        img = ImageOps.exif_transpose(img)
        if img.mode in ('RGBA', 'LA', 'P'):
            bg = Image.new('RGB', img.size, (255, 255, 255))
            rgba = img.convert('RGBA')
            bg.paste(rgba, mask=rgba.split()[3])
            img = bg
        elif img.mode != 'RGB':
            img = img.convert('RGB')

        img = ImageOps.fit(img, (400, 400), method=Image.Resampling.LANCZOS)
        filename = f'{secrets.token_hex(16)}.jpg'
        img.save(os.path.join(AVATAR_DIR, filename), format='JPEG', quality=86, optimize=True)
        return filename, None
    except ImportError:
        stream.seek(0)
        filename = f'{secrets.token_hex(16)}{ext}'
        file_storage.save(os.path.join(AVATAR_DIR, filename))
        return filename, None
    except Exception:
        return None, 'Не удалось обработать изображение'


def _delete_avatar_file(filename):
    if not filename:
        return
    safe_name = os.path.basename(filename)
    path = os.path.join(AVATAR_DIR, safe_name)
    if os.path.isfile(path):
        try:
            os.remove(path)
        except OSError:
            pass


def _safe_redirect_url(fallback_endpoint='feed'):
    ref = request.referrer
    if ref:
        parsed = urlparse(ref)
        if (not parsed.netloc) or parsed.netloc == request.host:
            return ref
    return url_for(fallback_endpoint)


def _smtp_configured():
    return bool(
        os.environ.get('SMTP_HOST')
        and os.environ.get('SMTP_USER')
        and os.environ.get('SMTP_PASSWORD')
    )


def _send_email_raw(to_email, subject, body):
    if not _smtp_configured() or not to_email:
        return False

    host = os.environ.get('SMTP_HOST')
    port = int(os.environ.get('SMTP_PORT', '587'))
    user = os.environ.get('SMTP_USER')
    password = os.environ.get('SMTP_PASSWORD')
    sender = os.environ.get('SMTP_FROM') or user

    msg = EmailMessage()
    msg['Subject'] = subject
    msg['From'] = sender
    msg['To'] = to_email
    msg.set_content(body)

    try:
        if port == 465:
            with smtplib.SMTP_SSL(host, port, timeout=4) as server:
                server.login(user, password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=4) as server:
                server.starttls()
                server.login(user, password)
                server.send_message(msg)
        return True
    except Exception:
        return False


def _send_telegram_raw(chat_id, text_body):
    token = os.environ.get('TELEGRAM_BOT_TOKEN')
    if not token or not chat_id:
        return False

    url = f'https://api.telegram.org/bot{token}/sendMessage'
    payload = json.dumps({'chat_id': chat_id, 'text': text_body}).encode('utf-8')
    req = urllib.request.Request(
        url,
        data=payload,
        headers={'Content-Type': 'application/json'},
        method='POST',
    )
    try:
        with urllib.request.urlopen(req, timeout=3) as resp:
            return resp.status == 200
    except Exception:
        return False


def _notify_user(user, subject, body):
    if not user:
        return
    if user.notify_telegram and user.telegram_chat_id:
        _send_telegram_raw(user.telegram_chat_id, f'{subject}\n\n{body}')
    if user.notify_email and user.email:
        _send_email_raw(user.email, subject, body)


def _password_reset_serializer():
    return URLSafeTimedSerializer(app.config['SECRET_KEY'])


def _blocked_user_ids(user_id):
    rows = Block.query.filter(
        (Block.blocker_id == user_id) | (Block.blocked_id == user_id)
    ).all()
    ids = set()
    for row in rows:
        ids.add(row.blocked_id if row.blocker_id == user_id else row.blocker_id)
    return ids


def is_blocked(user_a, user_b):
    return Block.query.filter(
        ((Block.blocker_id == user_a) & (Block.blocked_id == user_b)) |
        ((Block.blocker_id == user_b) & (Block.blocked_id == user_a))
    ).first() is not None


def _confirmed_count(plan_id):
    return Response.query.filter(
        Response.plan_id == plan_id,
        Response.status.in_(['accepted', 'confirmed']),
    ).count()


def _sync_plan_fill_status(plan):
    if plan.status not in ('active', 'filled'):
        return
    taken = _confirmed_count(plan.id)
    if taken >= (plan.max_people or 1):
        plan.status = 'filled'
    else:
        plan.status = 'active'


def _met_count(user_id):
    return db.session.query(Response.id).join(Plan, Response.plan_id == Plan.id).filter(
        Response.author_met.is_(True),
        Response.respondent_met.is_(True),
        or_(Plan.author_id == user_id, Response.respondent_id == user_id),
    ).count()


def _compute_nav_badges(user_id):
    pending_author = db.session.query(Response.id).join(Plan, Response.plan_id == Plan.id).filter(
        Plan.author_id == user_id,
        Plan.status == 'active',
        Response.status == 'pending',
        Response.chosen_alt.is_(None),
    ).count()

    pending_confirm = db.session.query(Response.id).join(Plan, Response.plan_id == Plan.id).filter(
        Response.respondent_id == user_id,
        Plan.status == 'active',
        Response.status == 'pending',
        Response.chosen_alt.isnot(None),
    ).count()

    active_chats = db.session.query(
        Response.id,
        Response.author_last_read_msg_id,
        Response.respondent_last_read_msg_id,
        Plan.author_id,
    ).join(Plan, Response.plan_id == Plan.id).filter(
        Response.status.in_(['accepted', 'confirmed']),
        or_(Plan.author_id == user_id, Response.respondent_id == user_id),
    ).all()

    unread_chats = 0
    if active_chats:
        chat_ids = [c.id for c in active_chats]
        latest_other = dict(
            db.session.query(Message.response_id, func.max(Message.id))
            .filter(Message.response_id.in_(chat_ids), Message.sender_id != user_id)
            .group_by(Message.response_id)
            .all()
        )
        for c in active_chats:
            last_read = c.author_last_read_msg_id if c.author_id == user_id else c.respondent_last_read_msg_id
            max_other_id = latest_other.get(c.id) or 0
            if max_other_id > (last_read or 0):
                unread_chats += 1

    return {
        'pending_author': pending_author,
        'pending_confirm': pending_confirm,
        'unread_chats': unread_chats,
    }


# ---------- Jinja helpers (module-level, доступны и в макросах) ----------

def _initials(username):
    return username[:2].upper() if username else '??'


def _avatar_url(user):
    if user and getattr(user, 'avatar_filename', None):
        return url_for('avatar_media', filename=user.avatar_filename)
    return None


def _status_label(status):
    return STATUS_LABELS.get(status, status)


def _status_class(status):
    if status in ('accepted', 'confirmed', 'active', 'resolved'):
        return 'ok'
    if status in ('rejected', 'cancelled', 'expired', 'dismissed'):
        return 'bad'
    return 'wait'


def _plan_status_label(status):
    return PLAN_STATUS_LABELS.get(status, status)


def _category_icon(text):
    t = (text or '').lower()
    if 'кофе' in t:
        return '☕'
    if 'кафе' in t or 'ресторан' in t or 'ужин' in t:
        return '🍽️'
    if 'кино' in t:
        return '🎬'
    if 'прогул' in t or 'парк' in t:
        return '🚶'
    if 'настол' in t or 'игр' in t:
        return '🎲'
    if 'выстав' in t or 'музей' in t:
        return '🖼️'
    return '✨'


# Регистрируем хелперы как глобальные функции Jinja2 — теперь они видны
# из импортированных макросов даже без «with context».
app.jinja_env.globals.update(
    initials=_initials,
    avatar_url=_avatar_url,
    age_label=_age_label,
    status_label=_status_label,
    status_class=_status_class,
    plan_status_label=_plan_status_label,
    confirmed_count=_confirmed_count,
    category_icon=_category_icon,
    CATEGORIES=CATEGORIES,
    get_csrf_token=get_csrf_token,
)


@app.context_processor
def inject_helpers():
    badges = {'pending_author': 0, 'pending_confirm': 0, 'unread_chats': 0}
    if (
        current_user.is_authenticated
        and request.endpoint not in ('static', 'avatar_media')
    ):
        badges = _compute_nav_badges(current_user.id)

    return dict(
        initials=_initials,
        avatar_url=_avatar_url,
        age_label=_age_label,
        status_label=_status_label,
        status_class=_status_class,
        plan_status_label=_plan_status_label,
        confirmed_count=_confirmed_count,
        category_icon=_category_icon,
        CATEGORIES=CATEGORIES,
        csrf_token=get_csrf_token,
        nav_badges=badges,
        is_admin=_is_admin(current_user),
        today_date=date.today(),
        canonical_url=request.base_url,
    )


# ---------- SEO (robots.txt & sitemap.xml) ----------

@app.route('/robots.txt')
def robots_txt():
    return send_from_directory(
        BASE_DIR, 'robots.txt', mimetype='text/plain; charset=utf-8', max_age=3600
    )


@app.route('/sitemap.xml')
def sitemap_xml():
    return send_from_directory(
        BASE_DIR, 'sitemap.xml', mimetype='application/xml; charset=utf-8', max_age=3600
    )


# ---------- Media ----------

@app.route('/media/avatars/<path:filename>')
def avatar_media(filename):
    return send_from_directory(AVATAR_DIR, os.path.basename(filename), max_age=86400)


# ---------- Auth ----------

@app.route('/')
def index():
    return redirect(url_for('feed') if current_user.is_authenticated else url_for('login'))


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        if _is_rate_limited('register', _client_ip(), limit=5, window_seconds=900):
            flash('Слишком много попыток регистрации. Попробуйте позже.')
            return redirect(url_for('register'))

        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        birth_date = _parse_date(request.form.get('birth_date'))
        email = request.form.get('email', '').strip().lower()
        city = request.form.get('city', '').strip()
        bio = request.form.get('bio', '').strip()

        if len(username) < 3 or len(username) > 80:
            flash('Имя пользователя должно быть от 3 до 80 символов')
            return redirect(url_for('register'))

        if len(password) < 6:
            flash('Пароль должен содержать минимум 6 символов')
            return redirect(url_for('register'))

        today = date.today()
        if not birth_date or birth_date > today:
            flash('Укажите корректную дату рождения')
            return redirect(url_for('register'))

        age = _compute_age(birth_date)
        if age < 18 or age > 120:
            flash('Регистрация доступна только с 18 лет')
            return redirect(url_for('register'))

        if email and ('@' not in email or len(email) > 120):
            flash('Укажите корректный email')
            return redirect(url_for('register'))

        if email and User.query.filter(func.lower(User.email) == email).first():
            flash('Этот email уже используется')
            return redirect(url_for('register'))

        if len(city) > 100:
            flash('Название города не должно превышать 100 символов')
            return redirect(url_for('register'))

        if len(bio) > 500:
            flash('Описание профиля не должно превышать 500 символов')
            return redirect(url_for('register'))

        if User.query.filter_by(username=username).first():
            flash('Имя пользователя уже занято')
            return redirect(url_for('register'))

        avatar_filename, avatar_err = _save_avatar(request.files.get('avatar'))
        if avatar_err:
            flash(avatar_err)
            return redirect(url_for('register'))

        user = User(
            username=username,
            password_hash=generate_password_hash(password),
            birth_date=birth_date,
            avatar_filename=avatar_filename,
            email=email,
            city=city,
            bio=bio,
        )
        db.session.add(user)
        db.session.commit()
        login_user(user)
        flash('Добро пожаловать!')
        return redirect(url_for('feed'))

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        if _is_rate_limited('login', _client_ip(), limit=10, window_seconds=300):
            flash('Слишком много попыток входа. Подождите 5 минут.')
            return redirect(url_for('login'))

        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        user = User.query.filter_by(username=username).first()
        if user and check_password_hash(user.password_hash, password):
            login_user(user)
            return redirect(url_for('feed'))
        flash('Неверное имя пользователя или пароль')
        return redirect(url_for('login'))
    return render_template('login.html')


@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))


@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        if _is_rate_limited('forgot', _client_ip(), limit=5, window_seconds=900):
            flash('Слишком много запросов. Попробуйте позже.')
            return redirect(url_for('forgot_password'))

        if not _smtp_configured():
            flash('Отправка email не настроена на сервере. Обратитесь к администратору.')
            return redirect(url_for('forgot_password'))

        email = request.form.get('email', '').strip().lower()
        user = User.query.filter(func.lower(User.email) == email).first() if email else None
        if user:
            s = _password_reset_serializer()
            token = s.dumps({'uid': user.id, 'p': user.password_hash[:12]}, salt='password-reset')
            reset_url = url_for('reset_password', token=token, _external=True)
            _send_email_raw(
                user.email,
                'Сброс пароля — Давай встретимся',
                f'Здравствуйте, {user.username}!\n\n'
                f'Для смены пароля перейдите по ссылке (действует 1 час):\n{reset_url}\n\n'
                f'Если вы не запрашивали сброс пароля, просто проигнорируйте это письмо.',
            )

        flash('Если этот email привязан к аккаунту, мы отправили ссылку для сброса пароля.')
        return redirect(url_for('login'))

    return render_template('forgot_password.html', smtp_ready=_smtp_configured())


@app.route('/reset-password/<token>', methods=['GET', 'POST'])
def reset_password(token):
    s = _password_reset_serializer()
    try:
        data = s.loads(token, salt='password-reset', max_age=3600)
        user = db.session.get(User, int(data['uid']))
        if not user or user.password_hash[:12] != data.get('p'):
            raise BadSignature('invalid')
    except (BadSignature, SignatureExpired, KeyError, TypeError, ValueError):
        flash('Ссылка для сброса пароля недействительна или устарела.')
        return redirect(url_for('login'))

    if request.method == 'POST':
        new_pw = request.form.get('new_password', '')
        confirm_pw = request.form.get('confirm_password', '')
        if len(new_pw) < 6:
            flash('Пароль должен содержать минимум 6 символов')
            return redirect(url_for('reset_password', token=token))
        if new_pw != confirm_pw:
            flash('Пароли не совпадают')
            return redirect(url_for('reset_password', token=token))

        user.password_hash = generate_password_hash(new_pw)
        db.session.commit()
        flash('Пароль обновлён! Теперь можно войти.')
        return redirect(url_for('login'))

    return render_template('reset_password.html', token=token)


# ---------- Profile ----------

@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    if request.method == 'POST':
        city = request.form.get('city', '').strip()
        bio = request.form.get('bio', '').strip()
        email = request.form.get('email', '').strip().lower()
        tg_chat_id = request.form.get('telegram_chat_id', '').strip()
        notify_email = request.form.get('notify_email') == '1'
        notify_telegram = request.form.get('notify_telegram') == '1'
        remove_avatar = request.form.get('remove_avatar') == '1'

        if len(city) > 100:
            flash('Название города не должно превышать 100 символов')
            return redirect(url_for('profile'))

        if len(bio) > 500:
            flash('Описание профиля не должно превышать 500 символов')
            return redirect(url_for('profile'))

        if email and ('@' not in email or len(email) > 120):
            flash('Укажите корректный email')
            return redirect(url_for('profile'))

        if email:
            conflict = User.query.filter(
                func.lower(User.email) == email,
                User.id != current_user.id,
            ).first()
            if conflict:
                flash('Этот email уже используется другим пользователем')
                return redirect(url_for('profile'))

        if len(tg_chat_id) > 64:
            flash('Некорректный Telegram Chat ID')
            return redirect(url_for('profile'))

        if remove_avatar and current_user.avatar_filename:
            _delete_avatar_file(current_user.avatar_filename)
            current_user.avatar_filename = None

        uploaded = request.files.get('avatar')
        if uploaded and uploaded.filename:
            new_filename, avatar_err = _save_avatar(uploaded)
            if avatar_err:
                flash(avatar_err)
                return redirect(url_for('profile'))
            if current_user.avatar_filename:
                _delete_avatar_file(current_user.avatar_filename)
            current_user.avatar_filename = new_filename

        current_user.city = city
        current_user.bio = bio
        current_user.email = email
        current_user.telegram_chat_id = tg_chat_id
        current_user.notify_email = notify_email and bool(email)
        current_user.notify_telegram = notify_telegram and bool(tg_chat_id)
        db.session.commit()
        flash('Профиль обновлён')
        return redirect(url_for('profile'))

    blocked_rows = Block.query.filter_by(blocker_id=current_user.id).order_by(Block.created_at.desc()).all()
    blocked_users = [db.session.get(User, row.blocked_id) for row in blocked_rows]
    blocked_users = [u for u in blocked_users if u is not None]
    met_total = _met_count(current_user.id)
    return render_template(
        'profile.html',
        blocked_users=blocked_users,
        met_total=met_total,
        tg_configured=bool(os.environ.get('TELEGRAM_BOT_TOKEN')),
        smtp_configured=_smtp_configured(),
    )


@app.route('/profile/password', methods=['POST'])
@login_required
def change_password():
    current_pw = request.form.get('current_password', '')
    new_pw = request.form.get('new_password', '')
    confirm_pw = request.form.get('confirm_password', '')

    if not check_password_hash(current_user.password_hash, current_pw):
        flash('Неверный текущий пароль')
        return redirect(url_for('profile'))

    if len(new_pw) < 6:
        flash('Новый пароль должен содержать минимум 6 символов')
        return redirect(url_for('profile'))

    if new_pw != confirm_pw:
        flash('Новые пароли не совпадают')
        return redirect(url_for('profile'))

    current_user.password_hash = generate_password_hash(new_pw)
    db.session.commit()
    flash('Пароль успешно изменён')
    return redirect(url_for('profile'))


@app.route('/user/<int:user_id>')
@login_required
def user_profile(user_id):
    if user_id == current_user.id:
        return redirect(url_for('profile'))

    user = db.get_or_404(User, user_id)
    blocked_by_me = Block.query.filter_by(
        blocker_id=current_user.id, blocked_id=user.id
    ).first() is not None
    blocked_pair = is_blocked(current_user.id, user.id)

    active_plans = []
    if not blocked_pair:
        active_plans = Plan.query.filter(
            Plan.author_id == user.id,
            Plan.status == 'active',
            Plan.date >= date.today(),
        ).order_by(Plan.date, Plan.time).all()

    return render_template(
        'user_profile.html',
        user=user,
        blocked_by_me=blocked_by_me,
        blocked_pair=blocked_pair,
        active_plans=active_plans,
        met_total=_met_count(user.id),
    )


# ---------- Feed ----------

@app.route('/feed')
@login_required
def feed():
    today = date.today()
    base_query = Plan.query.filter(
        Plan.status == 'active',
        Plan.author_id != current_user.id,
        Plan.date >= today,
    )
    blocked_ids = _blocked_user_ids(current_user.id)
    if blocked_ids:
        base_query = base_query.filter(~Plan.author_id.in_(blocked_ids))

    total_plans = base_query.count()
    query = base_query

    q = request.args.get('q', '').strip()
    if q:
        pattern = f'%{q}%'
        query = query.filter(
            or_(
                Plan.activity.ilike(pattern),
                Plan.location.ilike(pattern),
                Plan.description.ilike(pattern),
                Plan.city.ilike(pattern),
            )
        )

    city_filter = request.args.get('city', '').strip()
    if city_filter:
        query = query.filter(Plan.city.ilike(f'%{city_filter}%'))

    date_preset = request.args.get('date_preset', '').strip()
    date_filter = request.args.get('date', '').strip()
    if date_preset == 'today':
        query = query.filter(Plan.date == today)
    elif date_preset == 'tomorrow':
        query = query.filter(Plan.date == today + timedelta(days=1))
    elif date_preset == 'weekend':
        weekday = today.weekday()
        if weekday == 5:
            query = query.filter(Plan.date.in_([today, today + timedelta(days=1)]))
        elif weekday == 6:
            query = query.filter(Plan.date == today)
        else:
            sat = today + timedelta(days=(5 - weekday))
            sun = sat + timedelta(days=1)
            query = query.filter(Plan.date.in_([sat, sun]))
    elif date_filter:
        parsed_date = _parse_date(date_filter)
        if parsed_date:
            query = query.filter(Plan.date == parsed_date)

    category = request.args.get('category', '').strip()
    if category:
        query = query.filter(Plan.activity.ilike(f'%{category}%'))

    try:
        page = max(1, int(request.args.get('page', 1)))
    except ValueError:
        page = 1

    pagination = query.order_by(Plan.date, Plan.time).paginate(
        page=page, per_page=10, error_out=False
    )
    return render_template(
        'feed.html',
        plans=pagination.items,
        pagination=pagination,
        total_plans=total_plans,
        active_q=q,
        active_city=city_filter,
        active_category=category,
        active_date=date_filter,
        active_preset=date_preset,
    )


# ---------- Plans ----------

def _validate_plan_form(form):
    activity = form.get('activity', '').strip()
    location = form.get('location', '').strip()
    city = form.get('city', '').strip()
    plan_date = _parse_date(form.get('date'))
    plan_time = _parse_time(form.get('time'))
    description = form.get('description', '').strip()

    try:
        max_people = int(form.get('max_people', 1))
    except ValueError:
        return None, 'Укажите корректное количество участников'

    if max_people < 1 or max_people > 20:
        return None, 'Количество участников должно быть от 1 до 20'
    if not activity or len(activity) > 200:
        return None, 'Укажите занятие (до 200 символов)'
    if not location or len(location) > 200:
        return None, 'Укажите место (до 200 символов)'
    if len(city) > 100:
        return None, 'Название города не должно превышать 100 символов'
    if not plan_date or not plan_time:
        return None, 'Укажите корректные дату и время'
    if plan_date < date.today():
        return None, 'Нельзя выбрать прошедшую дату'
    if len(description) > 2000:
        return None, 'Описание не должно превышать 2000 символов'

    return {
        'activity': activity,
        'location': location,
        'city': city,
        'date': plan_date,
        'time': plan_time,
        'description': description,
        'max_people': max_people,
    }, None


@app.route('/plan/create', methods=['GET', 'POST'])
@login_required
def create_plan():
    if request.method == 'POST':
        if _is_rate_limited('plan_create', current_user.id, limit=10, window_seconds=3600):
            flash('Слишком много планов за последний час. Попробуйте позже.')
            return redirect(url_for('create_plan'))

        data, err = _validate_plan_form(request.form)
        if err:
            flash(err)
            return redirect(url_for('create_plan'))

        plan = Plan(author_id=current_user.id, **data)
        db.session.add(plan)
        db.session.commit()
        flash('План опубликован')
        return redirect(url_for('my_plans'))
    return render_template('plan_create.html')


@app.route('/plan/<int:plan_id>/edit', methods=['GET', 'POST'])
@login_required
def edit_plan(plan_id):
    plan = db.get_or_404(Plan, plan_id)
    if plan.author_id != current_user.id:
        flash('Редактировать план может только автор')
        return redirect(url_for('feed'))

    if plan.status not in ('active', 'filled'):
        flash('Нельзя редактировать отменённый или завершённый план')
        return redirect(url_for('my_plans'))

    if request.method == 'POST':
        data, err = _validate_plan_form(request.form)
        if err:
            flash(err)
            return redirect(url_for('edit_plan', plan_id=plan.id))

        plan.activity = data['activity']
        plan.location = data['location']
        plan.city = data['city']
        plan.date = data['date']
        plan.time = data['time']
        plan.description = data['description']
        plan.max_people = data['max_people']
        _sync_plan_fill_status(plan)
        db.session.commit()
        flash('План обновлён')
        return redirect(url_for('my_plans'))

    return render_template('plan_edit.html', plan=plan)


@app.route('/plan/<int:plan_id>')
@login_required
def plan_detail(plan_id):
    plan = db.get_or_404(Plan, plan_id)
    my_response = Response.query.filter_by(
        plan_id=plan_id, respondent_id=current_user.id
    ).order_by(Response.created_at.desc()).first()

    blocked_by_me = False
    is_blocked_pair = False
    if plan.author_id != current_user.id:
        blocked_by_me = Block.query.filter_by(
            blocker_id=current_user.id, blocked_id=plan.author_id
        ).first() is not None
        is_blocked_pair = is_blocked(current_user.id, plan.author_id)

    return render_template(
        'plan_detail.html',
        plan=plan,
        my_response=my_response,
        blocked_by_me=blocked_by_me,
        is_blocked_pair=is_blocked_pair,
        author_met_total=_met_count(plan.author_id),
    )


@app.route('/my-plans')
@login_required
def my_plans():
    today = date.today()
    all_plans = Plan.query.filter_by(author_id=current_user.id).order_by(
        Plan.date.desc(), Plan.time.desc()
    ).all()
    upcoming_plans = [p for p in all_plans if p.date >= today and p.status in ('active', 'filled')]
    archived_plans = [p for p in all_plans if p not in upcoming_plans]
    return render_template(
        'my_plans.html',
        upcoming_plans=upcoming_plans,
        archived_plans=archived_plans,
    )


@app.route('/plan/<int:plan_id>/cancel', methods=['POST'])
@login_required
def cancel_plan(plan_id):
    plan = db.get_or_404(Plan, plan_id)
    if plan.author_id != current_user.id:
        flash('Только автор может отменить план')
        return redirect(url_for('feed'))

    if plan.status not in ('active', 'filled'):
        flash('План уже закрыт')
        return redirect(url_for('my_plans'))

    plan.status = 'cancelled'
    for resp in plan.responses:
        if resp.status == 'pending':
            resp.status = 'rejected'
        elif resp.status in ('accepted', 'confirmed'):
            resp.status = 'cancelled'

    db.session.commit()
    flash('План отменён')
    return redirect(_safe_redirect_url('my_plans'))


# ---------- Responses ----------

@app.route('/plan/<int:plan_id>/respond', methods=['POST'])
@login_required
def respond(plan_id):
    plan = db.get_or_404(Plan, plan_id)

    if plan.status != 'active':
        flash('Набор на этот план уже закрыт')
        return redirect(url_for('plan_detail', plan_id=plan_id))

    if plan.author_id == current_user.id:
        flash('Нельзя откликнуться на собственный план')
        return redirect(url_for('plan_detail', plan_id=plan_id))

    if is_blocked(current_user.id, plan.author_id):
        flash('Действие недоступно')
        return redirect(url_for('plan_detail', plan_id=plan_id))

    existing = Response.query.filter_by(
        plan_id=plan_id, respondent_id=current_user.id
    ).filter(Response.status.in_(['pending', 'accepted', 'confirmed'])).first()
    if existing:
        flash('Вы уже откликнулись на этот план')
        return redirect(url_for('plan_detail', plan_id=plan_id))

    response_type = request.form.get('response_type')
    if response_type not in ('accept', 'alternative'):
        flash('Выберите тип отклика')
        return redirect(url_for('plan_detail', plan_id=plan_id))

    if response_type == 'accept':
        resp = Response(
            plan_id=plan_id,
            respondent_id=current_user.id,
            response_type='accept',
            status='pending',
        )
    else:
        raw_alt1 = request.form.get('alt_time_1') or ''
        raw_alt2 = request.form.get('alt_time_2') or ''
        alt1 = _parse_time(raw_alt1) if raw_alt1.strip() else None
        alt2 = _parse_time(raw_alt2) if raw_alt2.strip() else None

        if not alt1:
            flash('Укажите корректный первый вариант времени')
            return redirect(url_for('plan_detail', plan_id=plan_id))
        if raw_alt2.strip() and not alt2:
            flash('Укажите корректный второй вариант времени')
            return redirect(url_for('plan_detail', plan_id=plan_id))

        resp = Response(
            plan_id=plan_id,
            respondent_id=current_user.id,
            response_type='alternative',
            alt_time_1=alt1,
            alt_time_2=alt2,
            status='pending',
        )

    db.session.add(resp)
    db.session.commit()
    _notify_user(
        plan.author,
        f'Новый отклик на «{plan.activity}»',
        f'{current_user.username} откликнулся(ась) на ваш план ({plan.date.strftime("%d.%m.%Y")}).',
    )
    flash('Отклик отправлен')
    return redirect(url_for('plan_detail', plan_id=plan_id))


@app.route('/plan/<int:plan_id>/responses')
@login_required
def responses(plan_id):
    plan = db.get_or_404(Plan, plan_id)
    if plan.author_id != current_user.id:
        flash('Доступ только для автора плана')
        return redirect(url_for('feed'))
    resps = Response.query.filter_by(plan_id=plan_id).order_by(Response.created_at).all()
    return render_template('responses.html', plan=plan, responses=resps)


@app.route('/response/<int:resp_id>/author_action', methods=['POST'])
@login_required
def author_action(resp_id):
    resp = db.get_or_404(Response, resp_id)
    plan = resp.plan

    if plan.author_id != current_user.id:
        flash('Только автор плана может выполнить это действие')
        return redirect(url_for('feed'))

    if plan.status != 'active':
        flash('Набор на этот план уже закрыт')
        return redirect(url_for('responses', plan_id=plan.id))

    if resp.status != 'pending':
        flash('Отклик уже обработан')
        return redirect(url_for('responses', plan_id=plan.id))

    action = request.form.get('action')
    if action not in ('accept', 'reject'):
        flash('Некорректное действие')
        return redirect(url_for('responses', plan_id=plan.id))

    if action == 'accept':
        if resp.response_type == 'accept':
            resp.status = 'accepted'
            _sync_plan_fill_status(plan)
            _notify_user(
                resp.respondent,
                f'Встреча подтверждена: «{plan.activity}»',
                f'{current_user.username} принял(а) ваш отклик. Чат открыт!',
            )
            flash('Встреча подтверждена')
        else:
            try:
                chosen = int(request.form.get('chosen_alt', ''))
            except ValueError:
                flash('Выберите вариант времени')
                return redirect(url_for('responses', plan_id=plan.id))

            if chosen not in (1, 2):
                flash('Некорректный вариант времени')
                return redirect(url_for('responses', plan_id=plan.id))
            if chosen == 1 and not resp.alt_time_1:
                flash('Вариант 1 не указан')
                return redirect(url_for('responses', plan_id=plan.id))
            if chosen == 2 and not resp.alt_time_2:
                flash('Вариант 2 не указан')
                return redirect(url_for('responses', plan_id=plan.id))

            resp.chosen_alt = chosen
            chosen_time = resp.alt_time_1 if chosen == 1 else resp.alt_time_2
            _notify_user(
                resp.respondent,
                f'Автор выбрал время для «{plan.activity}»',
                f'{current_user.username} выбрал(а) {chosen_time.strftime("%H:%M")}. Подтвердите встречу в «Мои отклики».',
            )
            flash('Вариант выбран. Ожидается подтверждение участника.')
    else:
        resp.status = 'rejected'
        flash('Отклик отклонён')

    db.session.commit()
    return redirect(url_for('responses', plan_id=plan.id))


@app.route('/my-responses')
@login_required
def my_responses():
    today = date.today()
    all_resps = Response.query.filter_by(respondent_id=current_user.id).order_by(
        Response.created_at.desc()
    ).all()
    active_resps = [
        r for r in all_resps
        if r.plan.date >= today and r.plan.status in ('active', 'filled') and r.status in ('pending', 'accepted', 'confirmed')
    ]
    archived_resps = [r for r in all_resps if r not in active_resps]
    return render_template(
        'my_responses.html',
        active_resps=active_resps,
        archived_resps=archived_resps,
    )


@app.route('/response/<int:resp_id>/confirm', methods=['POST'])
@login_required
def confirm_alternative(resp_id):
    resp = db.get_or_404(Response, resp_id)

    if resp.respondent_id != current_user.id:
        flash('Только отправитель отклика может подтвердить')
        return redirect(url_for('my_responses'))

    if resp.plan.status != 'active':
        flash('Набор на этот план уже закрыт')
        return redirect(url_for('my_responses'))

    if resp.response_type != 'alternative' or resp.chosen_alt is None:
        flash('Нет выбранного варианта для подтверждения')
        return redirect(url_for('my_responses'))

    if resp.status != 'pending':
        flash('Отклик уже обработан')
        return redirect(url_for('my_responses'))

    resp.status = 'confirmed'
    _sync_plan_fill_status(resp.plan)
    db.session.commit()
    _notify_user(
        resp.plan.author,
        f'Встреча подтверждена: «{resp.plan.activity}»',
        f'{current_user.username} подтвердил(а) выбранное время. Чат открыт!',
    )
    flash('Встреча подтверждена! Чат открыт.')
    return redirect(url_for('chat', resp_id=resp.id))


@app.route('/response/<int:resp_id>/cancel', methods=['POST'])
@login_required
def cancel_meeting(resp_id):
    resp = db.get_or_404(Response, resp_id)
    plan = resp.plan

    if current_user.id not in (plan.author_id, resp.respondent_id):
        flash('Доступ запрещён')
        return redirect(url_for('feed'))

    if resp.status not in ('accepted', 'confirmed'):
        flash('Можно отменить только подтверждённую встречу')
        return redirect(url_for('feed'))

    resp.status = 'cancelled'
    _sync_plan_fill_status(plan)
    db.session.commit()
    flash('Встреча отменена. Отправка новых сообщений прекращена.')

    if current_user.id == plan.author_id:
        return redirect(url_for('responses', plan_id=plan.id))
    return redirect(url_for('my_responses'))


@app.route('/response/<int:resp_id>/mark_met', methods=['POST'])
@login_required
def mark_met(resp_id):
    resp = db.get_or_404(Response, resp_id)
    plan = resp.plan

    if current_user.id not in (plan.author_id, resp.respondent_id):
        flash('Доступ запрещён')
        return redirect(url_for('feed'))

    if resp.status not in ('accepted', 'confirmed'):
        flash('Отметить можно только подтверждённую встречу')
        return redirect(_safe_redirect_url('my_responses'))

    if plan.date > date.today():
        flash('Отметить встречу можно в день мероприятия или позже')
        return redirect(_safe_redirect_url('my_responses'))

    if current_user.id == plan.author_id:
        resp.author_met = True
    else:
        resp.respondent_met = True

    db.session.commit()
    flash('Спасибо! Отметка о встрече сохранена.')
    return redirect(_safe_redirect_url('my_responses'))


# ---------- Chat ----------

def _chat_access(resp):
    plan = resp.plan
    if current_user.id not in (plan.author_id, resp.respondent_id):
        return 'Доступ запрещён'
    if plan.status not in ('active', 'filled') or resp.status not in ('accepted', 'confirmed'):
        return 'Чат откроется после подтверждения встречи'
    if is_blocked(plan.author_id, resp.respondent_id):
        return 'Отправка сообщений недоступна'
    return None


def _mark_chat_read(resp, user_id, max_msg_id):
    if not max_msg_id:
        return
    if user_id == resp.plan.author_id:
        if (resp.author_last_read_msg_id or 0) < max_msg_id:
            resp.author_last_read_msg_id = max_msg_id
            db.session.commit()
    elif user_id == resp.respondent_id:
        if (resp.respondent_last_read_msg_id or 0) < max_msg_id:
            resp.respondent_last_read_msg_id = max_msg_id
            db.session.commit()


def _serialize_message(msg):
    avatar = (
        url_for('avatar_media', filename=msg.sender.avatar_filename)
        if msg.sender.avatar_filename else None
    )
    return {
        'id': msg.id,
        'sender': msg.sender.username,
        'sender_id': msg.sender_id,
        'avatar_url': avatar,
        'content': msg.content,
        'time': msg.created_at.strftime('%H:%M'),
        'created_at_iso': msg.created_at.strftime('%Y-%m-%dT%H:%M:%SZ'),
    }


@app.route('/chats')
@login_required
def chats():
    rows = Response.query.join(Plan, Response.plan_id == Plan.id).filter(
        Response.status.in_(['accepted', 'confirmed', 'cancelled']),
        or_(Plan.author_id == current_user.id, Response.respondent_id == current_user.id),
    ).all()

    chat_items = []
    for r in rows:
        is_author = current_user.id == r.plan.author_id
        partner = r.respondent if is_author else r.plan.author
        if is_blocked(r.plan.author_id, r.respondent_id):
            continue

        last_msg = Message.query.filter_by(response_id=r.id).order_by(Message.id.desc()).first()
        last_read = r.author_last_read_msg_id if is_author else r.respondent_last_read_msg_id
        unread = Message.query.filter(
            Message.response_id == r.id,
            Message.sender_id != current_user.id,
            Message.id > (last_read or 0),
        ).count() if r.status in ('accepted', 'confirmed') and r.plan.status in ('active', 'filled') else 0

        is_open = r.status in ('accepted', 'confirmed') and r.plan.status in ('active', 'filled')
        sort_dt = last_msg.created_at if last_msg else r.created_at
        chat_items.append({
            'resp': r,
            'partner': partner,
            'last_msg': last_msg,
            'unread': unread,
            'is_open': is_open,
            'sort_dt': sort_dt,
        })

    chat_items.sort(key=lambda x: (x['is_open'], x['sort_dt']), reverse=True)
    return render_template('chats.html', chat_items=chat_items)


@app.route('/chat/<int:resp_id>')
@login_required
def chat(resp_id):
    resp = db.get_or_404(Response, resp_id)
    err = _chat_access(resp)
    if err:
        flash(err)
        return redirect(url_for('chats'))

    messages = Message.query.filter_by(response_id=resp_id).order_by(Message.id).all()
    if messages:
        _mark_chat_read(resp, current_user.id, messages[-1].id)

    is_author = current_user.id == resp.plan.author_id
    partner = resp.respondent if is_author else resp.plan.author

    other_resps = []
    if is_author:
        other_resps = Response.query.filter(
            Response.plan_id == resp.plan_id,
            Response.id != resp.id,
        ).order_by(Response.created_at).all()

    return render_template(
        'chat.html',
        resp=resp,
        messages=messages,
        partner=partner,
        other_resps=other_resps,
    )


@app.route('/chat/<int:resp_id>/send', methods=['POST'])
@login_required
def send_message(resp_id):
    if _is_rate_limited('chat_send', current_user.id, limit=20, window_seconds=30):
        return jsonify({'error': 'Слишком частые сообщения. Подождите немного.'}), 429

    resp = db.get_or_404(Response, resp_id)
    err = _chat_access(resp)
    if err:
        return jsonify({'error': err}), 403

    content = request.form.get('content', '').strip()
    if not content:
        return jsonify({'error': 'Пустое сообщение'}), 400
    if len(content) > 2000:
        return jsonify({'error': 'Сообщение слишком длинное (максимум 2000 символов)'}), 400

    msg = Message(response_id=resp_id, sender_id=current_user.id, content=content)
    db.session.add(msg)
    db.session.flush()
    if current_user.id == resp.plan.author_id:
        resp.author_last_read_msg_id = msg.id
    else:
        resp.respondent_last_read_msg_id = msg.id
    db.session.commit()

    partner = resp.respondent if current_user.id == resp.plan.author_id else resp.plan.author
    _notify_user(
        partner,
        f'Новое сообщение от {current_user.username} («{resp.plan.activity}»)',
        content[:300],
    )

    payload = _serialize_message(msg)
    payload['ok'] = True
    return jsonify(payload)


@app.route('/chat/<int:resp_id>/messages')
@login_required
def get_messages(resp_id):
    resp = db.get_or_404(Response, resp_id)
    err = _chat_access(resp)
    if err:
        return jsonify([]), 403

    query = Message.query.filter_by(response_id=resp_id)
    after_id = request.args.get('after_id')
    if after_id is not None:
        try:
            query = query.filter(Message.id > int(after_id))
        except ValueError:
            pass

    msgs = query.order_by(Message.id).all()
    if msgs:
        _mark_chat_read(resp, current_user.id, msgs[-1].id)
    return jsonify([_serialize_message(m) for m in msgs])


# ---------- Block & Reports ----------

@app.route('/block/<int:user_id>', methods=['POST'])
@login_required
def block_user(user_id):
    db.get_or_404(User, user_id)
    if user_id == current_user.id:
        flash('Нельзя заблокировать себя')
        return redirect(url_for('feed'))

    if not Block.query.filter_by(blocker_id=current_user.id, blocked_id=user_id).first():
        db.session.add(Block(blocker_id=current_user.id, blocked_id=user_id))
        db.session.commit()
        flash('Пользователь заблокирован')

    return redirect(_safe_redirect_url('feed'))


@app.route('/unblock/<int:user_id>', methods=['POST'])
@login_required
def unblock_user(user_id):
    block = Block.query.filter_by(blocker_id=current_user.id, blocked_id=user_id).first()
    if block:
        db.session.delete(block)
        db.session.commit()
        flash('Пользователь разблокирован')

    return redirect(_safe_redirect_url('feed'))


@app.route('/report', methods=['POST'])
@login_required
def create_report():
    if _is_rate_limited('report', current_user.id, limit=10, window_seconds=3600):
        flash('Слишком много жалоб за последний час')
        return redirect(_safe_redirect_url('feed'))

    target_type = request.form.get('target_type', '').strip()
    reason = request.form.get('reason', '').strip()
    try:
        target_id = int(request.form.get('target_id', ''))
    except ValueError:
        flash('Некорректный объект жалобы')
        return redirect(_safe_redirect_url('feed'))

    if target_type not in ('plan', 'user', 'chat') or not reason or len(reason) > 500:
        flash('Укажите причину жалобы (до 500 символов)')
        return redirect(_safe_redirect_url('feed'))

    report = Report(
        reporter_id=current_user.id,
        target_type=target_type,
        target_id=target_id,
        reason=reason,
    )
    db.session.add(report)
    db.session.commit()
    flash('Жалоба отправлена модератору')
    return redirect(_safe_redirect_url('feed'))


@app.route('/admin/reports')
@login_required
def admin_reports():
    if not _is_admin(current_user):
        abort(403)

    rows = Report.query.order_by(
        (Report.status != 'open'),
        Report.created_at.desc(),
    ).all()

    items = []
    for rep in rows:
        target_label = f'{rep.target_type} #{rep.target_id}'
        target_link = None
        if rep.target_type == 'plan':
            p = db.session.get(Plan, rep.target_id)
            if p:
                target_label = f'План: {p.activity} (автор: {p.author.username})'
                target_link = url_for('plan_detail', plan_id=p.id)
        elif rep.target_type == 'user':
            u = db.session.get(User, rep.target_id)
            if u:
                target_label = f'Пользователь: {u.username}'
                target_link = url_for('user_profile', user_id=u.id)
        elif rep.target_type == 'chat':
            r = db.session.get(Response, rep.target_id)
            if r:
                target_label = f'Чат по плану «{r.plan.activity}» ({r.plan.author.username} ↔ {r.respondent.username})'
        items.append({
            'report': rep,
            'target_label': target_label,
            'target_link': target_link,
        })

    return render_template('reports.html', items=items)


@app.route('/admin/reports/<int:report_id>/action', methods=['POST'])
@login_required
def admin_report_action(report_id):
    if not _is_admin(current_user):
        abort(403)

    rep = db.get_or_404(Report, report_id)
    action = request.form.get('action')
    if action == 'resolve':
        rep.status = 'resolved'
        flash('Жалоба отмечена как решённая')
    elif action == 'dismiss':
        rep.status = 'dismissed'
        flash('Жалоба отклонена')
    elif action == 'cancel_plan' and rep.target_type == 'plan':
        plan = db.session.get(Plan, rep.target_id)
        if plan and plan.status in ('active', 'filled'):
            plan.status = 'cancelled'
            for resp in plan.responses:
                if resp.status == 'pending':
                    resp.status = 'rejected'
                elif resp.status in ('accepted', 'confirmed'):
                    resp.status = 'cancelled'
        rep.status = 'resolved'
        flash('План отменён, жалоба закрыта')
    else:
        flash('Неизвестное действие')

    db.session.commit()
    return redirect(url_for('admin_reports'))


if __name__ == '__main__':
    app.run(debug=os.environ.get('FLASK_DEBUG') == '1')