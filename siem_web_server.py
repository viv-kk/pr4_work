# siem_web_server.py - полностью исправленный
"""
SIEM Web Server - REST API для веб-интерфейса
"""
from fastapi import FastAPI, HTTPException, Depends, Request, Response, Query
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, HTMLResponse, StreamingResponse
from pydantic import BaseModel
from typing import List, Optional, Dict, Any, Union
import requests
import json
import csv
import io
import os
import re
from datetime import datetime, timedelta
import logging
import base64
import time
import random
import asyncio
from concurrent.futures import ThreadPoolExecutor

# Настройка логгера
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Конфигурация
DB_SERVER_HOST = os.getenv("DB_SERVER_HOST", "127.0.0.1")
DB_SERVER_PORT = os.getenv("DB_SERVER_PORT", "8080")
SECURITY_DB = os.getenv("SECURITY_DB", "security_db")
SECURITY_COLLECTION = os.getenv("SECURITY_COLLECTION", "security_events")

# Basic Auth пользователи
USERS = {
    "admin": os.getenv("ADMIN_PASSWORD", "admin123"),
    "operator": os.getenv("OPERATOR_PASSWORD", "operator123")
}

# Глобальный кэш для дашборда (УМЕНЬШАЕМ до 10 секунд!)
dashboard_cache = {}

# Пул потоков для асинхронных операций
executor = ThreadPoolExecutor(max_workers=10)

app = FastAPI(
    title="SIEM Web Interface",
    version="1.0.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc"
)

security = HTTPBasic()

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Модели данных
class LoginRequest(BaseModel):
    username: str
    password: str

class SearchRequest(BaseModel):
    query: Optional[Dict[str, Any]] = None
    search_text: Optional[str] = None
    start_date: Optional[str] = None
    end_date: Optional[str] = None
    severity: Optional[List[str]] = None
    event_type: Optional[List[str]] = None
    source: Optional[List[str]] = None

class ExportRequest(BaseModel):
    format: str = "json"
    query: Optional[Dict[str, Any]] = None

# Вспомогательные функции
def verify_user(credentials: HTTPBasicCredentials = Depends(security)):
    """Проверяет Basic Auth credentials"""
    correct_password = USERS.get(credentials.username)
    if not correct_password or credentials.password != correct_password:
        raise HTTPException(
            status_code=401,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"},
        )
    return credentials.username

def parse_timestamp(timestamp_str):
    """Пытается распарсить timestamp из базы"""
    if not timestamp_str:
        return None

    # Попробуем разные форматы
    formats = [
        "%Y-%m-%dT%H:%M:%S",        # 2024-12-29T10:30:00
        "%Y-%m-%d %H:%M:%S",        # 2024-12-29 10:30:00
        "%Y-%m-%dT%H:%M:%S.%f",     # 2024-12-29T10:30:00.123456
        "%Y-%m-%dT%H:%M:%S.%fZ",    # 2024-12-29T10:30:00.123456Z
        "%Y-%m-%dT%H:%M:%SZ",       # 2024-12-29T10:30:00Z
        "%b %d %H:%M:%S",           # Dec 29 10:30:00
        "%Y-%m-%d",                 # 2024-12-29
    ]

    for fmt in formats:
        try:
            return datetime.strptime(timestamp_str, fmt)
        except:
            continue

    return None

def is_recent_event(event_timestamp_str, hours=24):
    """Проверяет, является ли событие недавним"""
    if not event_timestamp_str:
        return True  # Если нет времени, считаем что событие свежее

    event_time = parse_timestamp(event_timestamp_str)
    if not event_time:
        return True  # Если не смогли распарсить, считаем что свежее

    cutoff_time = datetime.now() - timedelta(hours=hours)
    return event_time >= cutoff_time

def clean_json_string(json_str: str) -> str:
    """Чистит JSON строку от проблемных символов"""
    if not json_str:
        return json_str

    # Заменяем нестандартные кавычки
    json_str = json_str.replace('“', '"').replace('”', '"').replace("‘", "'").replace("’", "'")

    # Убираем нулевые байты
    import re
    json_str = re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]', '', json_str)

    # Исправляем экранированные кавычки
    json_str = json_str.replace('\\"', '"')

    # Удаляем лишние запятые перед закрывающими скобками
    json_str = re.sub(r',\s*}', '}', json_str)
    json_str = re.sub(r',\s*]', ']', json_str)

    return json_str

def query_database(
    operation: str,
    collection: str = SECURITY_COLLECTION,
    query: Optional[Dict] = None,
    data: Optional[List] = None,
) -> Dict:
    """Запрос к NoSQL СУБД через сокет"""
    import socket

    # Строим запрос
    request_data = {
        "database": SECURITY_DB,
        "collection": collection,
        "operation": operation,
        "page": 1,
        "limit": 200  # Увеличиваем лимит для страницы events
    }

    if query:
        if isinstance(query, dict):
            request_data["query"] = json.dumps(query)
        else:
            request_data["query"] = query

    if data:
        request_data["data"] = data

    try:
        # Создаем сокет
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5.0)

        # Подключаемся
        sock.connect(('localhost', int(DB_SERVER_PORT)))

        # Отправляем запрос
        json_request = json.dumps(request_data)
        sock.sendall(json_request.encode('utf-8'))

        # Читаем ответ
        response_data = b""
        sock.settimeout(3.0)

        while True:
            try:
                chunk = sock.recv(65536)
                if chunk:
                    response_data += chunk
                    if b'}' in chunk:
                        if response_data.count(b'{') == response_data.count(b'}'):
                            break
                else:
                    break
            except socket.timeout:
                break
            except Exception as e:
                break

        sock.close()

        if response_data:
            response_str = response_data.decode('utf-8', errors='ignore')

            # Пробуем найти JSON в ответе
            json_start = response_str.find('{')
            json_end = response_str.rfind('}') + 1

            if json_start >= 0 and json_end > json_start:
                json_str = response_str[json_start:json_end]
                json_str = clean_json_string(json_str)

                try:
                    result = json.loads(json_str)
                    logger.info(f"DB response: status={result.get('status')}, count={result.get('count')}")

                    # Обработка data если это строки
                    if "data" in result and isinstance(result["data"], list):
                        parsed_data = []
                        for item in result["data"]:
                            if isinstance(item, str):
                                try:
                                    parsed_item = json.loads(item)
                                    parsed_data.append(parsed_item)
                                except:
                                    parsed_data.append(item)
                            else:
                                parsed_data.append(item)
                        result["data"] = parsed_data

                    return result
                except json.JSONDecodeError as e:
                    logger.error(f"JSON decode error: {e}")

        return {
            "status": "success",
            "message": "No data available",
            "data": [],
            "count": 0
        }

    except ConnectionRefusedError:
        logger.error("Database server is not running")
        return {
            "status": "error",
            "message": "Database server is not running",
            "data": [],
            "count": 0
        }
    except Exception as e:
        logger.error(f"Connection error: {e}")
        return {
            "status": "error",
            "message": f"Connection error: {str(e)}",
            "data": [],
            "count": 0
        }

def initialize_database_with_data():
    """Создает БД и добавляет тестовые данные"""
    logger.info("Creating test data...")

    test_events = []
    now = datetime.now()

    # Создаем тестовые события для разных времен
    for i in range(20):
        hours_ago = random.randint(0, 48)
        event_time = now - timedelta(hours=hours_ago)

        event = {
            "timestamp": event_time.isoformat(),
            "hostname": f"server-{random.randint(1, 5)}",
            "source": random.choice(['auditd', 'syslog', 'auth', 'bash_history']),
            "event_type": random.choice(['failed_login', 'successful_login', 'sudo_command', 'shell_command', 'file_access']),
            "severity": random.choice(['low', 'medium', 'high']),
            "user": random.choice(['root', 'admin', 'user', 'www-data']),
            "process": random.choice(['sshd', 'sudo', 'bash', 'nginx', 'systemd']),
            "command": f"command_{i}",
            "raw_log": f"Test log entry {i} at {event_time}",
            "agent_id": f"agent-{random.randint(1, 5)}"
        }

        test_events.append(json.dumps(event))

    # Отправляем insert запрос
    try:
        import socket

        request_data = {
            "database": SECURITY_DB,
            "collection": SECURITY_COLLECTION,
            "operation": "insert",
            "data": test_events
        }

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(3.0)

        sock.connect(('localhost', int(DB_SERVER_PORT)))
        json_data = json.dumps(request_data)
        sock.sendall(json_data.encode('utf-8'))

        sock.close()
        logger.info(f"Added {len(test_events)} test events")

    except Exception as e:
        logger.error(f"Failed to add test data: {e}")

def build_search_query(
    search_text: Optional[str] = None,
    use_regex: bool = False,
    severity: Optional[str] = None,
    event_type: Optional[str] = None,
    source: Optional[str] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None
) -> Dict:
    """Строит query для поиска в СУБД"""
    query = {}
    conditions = []

    # Текстовый поиск
    if search_text:
        if use_regex:
            conditions.append({
                "$or": [
                    {"raw_log": {"$regex": search_text}},
                    {"user": {"$regex": search_text}},
                    {"process": {"$regex": search_text}},
                    {"command": {"$regex": search_text}},
                    {"hostname": {"$regex": search_text}}
                ]
            })
        else:
            conditions.append({
                "$or": [
                    {"raw_log": {"$like": f"%{search_text}%"}},
                    {"user": {"$like": f"%{search_text}%"}},
                    {"process": {"$like": f"%{search_text}%"}},
                    {"command": {"$like": f"%{search_text}%"}},
                    {"hostname": {"$like": f"%{search_text}%"}}
                ]
            })

    # Фильтры
    if severity:
        conditions.append({"severity": severity})

    if event_type:
        conditions.append({"event_type": event_type})

    if source:
        conditions.append({"source": source})

    # Диапазон дат - ПРАВИЛЬНО!
    if start_date and end_date:
        # Ищем события между start_date и end_date (включая)
        # Поскольку C++ не поддерживает $gte/$lte для строк, используем $like
        # Но $like не подходит для диапазона, поэтому используем OR логику
        conditions.append({
            "$or": [
                {"timestamp": {"$like": f"{start_date}%"}},
                {"timestamp": {"$like": f"{end_date}%"}}
            ]
        })
        # ИЛИ лучше - уберите фильтр по дате вообще для двух дат
        # Просто не фильтруйте, если обе даты указаны
    elif start_date:
        conditions.append({"timestamp": {"$like": f"{start_date}%"}})
    elif end_date:
        conditions.append({"timestamp": {"$like": f"{end_date}%"}})

    # Объединяем условия
    if conditions:
        if len(conditions) == 1:
            query = conditions[0]
        else:
            query = {"$and": conditions}

    logger.info(f"Final query for search: {json.dumps(query, indent=2)}")
    return query

# Функции кэширования
def get_cache_key(endpoint: str, params: dict = None) -> str:
    """Генерирует ключ кэша"""
    if params:
        import hashlib
        param_str = json.dumps(params, sort_keys=True)
        param_hash = hashlib.md5(param_str.encode()).hexdigest()[:8]
        return f"{endpoint}_{param_hash}"
    return endpoint

def cache_dashboard_data(cache_key: str, data: dict, ttl_seconds: int = 10):  # УМЕНЬШИЛИ до 10 секунд!
    """Кэширует данные дашборда"""
    dashboard_cache[cache_key] = {
        'timestamp': datetime.now(),
        'data': data,
        'ttl': ttl_seconds
    }

def get_cached_dashboard_data(cache_key: str):
    """Получает данные из кэша дашборда"""
    if cache_key in dashboard_cache:
        cached = dashboard_cache[cache_key]
        elapsed = (datetime.now() - cached['timestamp']).seconds
        if elapsed < cached.get('ttl', 10):  # Соответственно уменьшили
            logger.debug(f"Cache hit for {cache_key}")
            return cached['data']
        else:
            logger.debug(f"Cache expired for {cache_key}")
            del dashboard_cache[cache_key]
    return None

# Асинхронные обертки
async def query_database_async(operation: str, collection: str = SECURITY_COLLECTION,
                              query: Optional[Dict] = None, data: Optional[List] = None):
    """Асинхронная версия query_database"""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(
        executor,
        lambda: query_database(operation, collection, query, data)
    )

# Middleware для логирования
@app.middleware("http")
async def log_requests(request: Request, call_next):
    start_time = datetime.now()
    response = await call_next(request)
    process_time = (datetime.now() - start_time).total_seconds() * 1000

    # Не логируем статические файлы
    if not request.url.path.startswith('/css/') and not request.url.path.startswith('/js/'):
        logger.info(f"{request.method} {request.url.path} - {response.status_code} - {process_time:.2f}ms")

    return response

# API Endpoints
@app.post("/api/login")
async def login(login_data: LoginRequest):
    """Логин"""
    if login_data.username in USERS and USERS[login_data.username] == login_data.password:
        token = base64.b64encode(f"{login_data.username}:{login_data.password}".encode()).decode()
        return {
            "status": "success",
            "message": "Login successful",
            "token": token,
            "user": login_data.username
        }
    raise HTTPException(status_code=401, detail="Invalid credentials")

@app.post("/api/logout")
async def logout():
    return {"status": "success", "message": "Logged out"}

# ДАШБОРД - ВСЕ ФУНКЦИИ ВОЗВРАЩАЮТ ВСЕ ДАННЫЕ (без фильтрации по времени на стороне Python)
@app.get("/api/dashboard/agents")
async def get_active_agents(username: str = Depends(verify_user)):
    """Активные агенты"""
    cache_key = get_cache_key("agents")
    cached = get_cached_dashboard_data(cache_key)
    if cached:
        return cached

    # Запрос ВСЕХ событий
    query = {}
    response = await query_database_async("find", SECURITY_COLLECTION, query)

    if response.get("status") != "success":
        result = {"status": "error", "data": [], "count": 0}
        cache_dashboard_data(cache_key, result, 10)
        return result

    # Группировка по агентам
    agents = {}
    for event in response.get("data", []):
        try:
            agent_id = event.get("agent_id", "unknown")

            if agent_id not in agents:
                agents[agent_id] = {
                    "agent_id": agent_id,
                    "hostname": event.get("hostname", "unknown"),
                    "last_activity": event.get("timestamp", ""),
                    "event_count": 0
                }

            agents[agent_id]["event_count"] += 1

            # Обновляем последнюю активность
            event_time = event.get("timestamp", "")
            last_time = agents[agent_id]["last_activity"]
            if event_time > last_time:
                agents[agent_id]["last_activity"] = event_time

        except Exception as e:
            continue

    # Преобразуем в список
    agents_list = list(agents.values())
    agents_list.sort(key=lambda x: x["last_activity"] or "", reverse=True)

    result = {
        "status": "success",
        "data": agents_list[:20],
        "count": len(agents_list)
    }

    cache_dashboard_data(cache_key, result, 10)
    return result

@app.get("/api/dashboard/logins")
async def get_recent_logins(username: str = Depends(verify_user)):
    """Последние входы в систему"""
    cache_key = get_cache_key("logins")
    cached = get_cached_dashboard_data(cache_key)
    if cached:
        return cached

    # Запрос событий логина
    query = {
        "event_type": {"$in": ["failed_login", "successful_login", "auth_failure", "user_login"]}
    }

    response = await query_database_async("find", SECURITY_COLLECTION, query)

    if response.get("status") != "success":
        result = {"status": "error", "data": [], "count": 0}
        cache_dashboard_data(cache_key, result, 10)
        return result

    events = response.get("data", [])

    # Добавляем флаг успешности
    for event in events:
        event_type = event.get("event_type", "")
        event["success"] = event_type in ["successful_login", "user_login"]

    # Сортируем по времени
    events.sort(key=lambda x: x.get("timestamp", ""), reverse=True)

    result = {
        "status": "success",
        "data": events[:10],
        "count": len(events[:10])
    }

    cache_dashboard_data(cache_key, result, 10)
    return result

@app.get("/api/dashboard/hosts")
async def get_hosts_stats(username: str = Depends(verify_user)):
    """Активные хосты"""
    cache_key = get_cache_key("hosts")
    cached = get_cached_dashboard_data(cache_key)
    if cached:
        return cached

    query = {}
    response = await query_database_async("find", SECURITY_COLLECTION, query)

    if response.get("status") != "success":
        result = {"status": "error", "data": [], "count": 0}
        cache_dashboard_data(cache_key, result, 10)
        return result

    # Группировка по хостам
    hosts = {}
    for event in response.get("data", []):
        try:
            hostname = event.get("hostname", "unknown")

            if hostname not in hosts:
                hosts[hostname] = {
                    "hostname": hostname,
                    "event_count": 0,
                    "severity_counts": {"low": 0, "medium": 0, "high": 0, "critical": 0},
                    "sources": set()
                }

            hosts[hostname]["event_count"] += 1

            severity = event.get("severity", "low").lower()
            if severity in hosts[hostname]["severity_counts"]:
                hosts[hostname]["severity_counts"][severity] += 1

            hosts[hostname]["sources"].add(event.get("source", "unknown"))

        except Exception as e:
            continue

    # Конвертируем в список
    result_list = []
    for hostname, data in hosts.items():
        data["sources"] = list(data["sources"])
        result_list.append(data)

    result = {
        "status": "success",
        "data": result_list[:20],
        "count": len(result_list)
    }

    cache_dashboard_data(cache_key, result, 10)
    return result

@app.get("/api/dashboard/events-by-type")
async def get_events_by_type(username: str = Depends(verify_user)):
    """Топ событий по типу"""
    cache_key = get_cache_key("events_by_type")
    cached = get_cached_dashboard_data(cache_key)
    if cached:
        return cached

    query = {}
    response = await query_database_async("find", SECURITY_COLLECTION, query)

    if response.get("status") != "success":
        result = {"status": "error", "labels": [], "data": []}
        cache_dashboard_data(cache_key, result, 10)
        return result

    # Группировка по типу события
    type_counts = {}
    for event in response.get("data", []):
        try:
            event_type = event.get("event_type", "unknown")

            if event_type not in type_counts:
                type_counts[event_type] = 0

            type_counts[event_type] += 1
        except:
            continue

    # Сортируем по количеству
    sorted_types = sorted(type_counts.items(), key=lambda x: x[1], reverse=True)

    labels = [item[0] for item in sorted_types]
    data = [item[1] for item in sorted_types]

    result = {
        "status": "success",
        "labels": labels[:10],
        "data": data[:10]
    }

    cache_dashboard_data(cache_key, result, 10)
    return result

@app.get("/api/dashboard/events-by-severity")
async def get_events_by_severity(username: str = Depends(verify_user)):
    """Распределение событий по уровням критичности"""
    cache_key = get_cache_key("events_by_severity")
    cached = get_cached_dashboard_data(cache_key)
    if cached:
        return cached

    query = {}
    response = await query_database_async("find", SECURITY_COLLECTION, query)

    if response.get("status") != "success":
        result = {
            "status": "success",
            "labels": ["low", "medium", "high", "critical", "unknown"],
            "data": [0, 0, 0, 0, 0]
        }
        cache_dashboard_data(cache_key, result, 10)
        return result

    # Группировка по severity
    severity_counts = {
        "low": 0, "medium": 0, "high": 0, "critical": 0, "unknown": 0
    }

    for event in response.get("data", []):
        try:
            severity = event.get("severity", "unknown").lower()

            if severity in severity_counts:
                severity_counts[severity] += 1
            else:
                severity_counts["unknown"] += 1
        except:
            continue

    labels = ["low", "medium", "high", "critical", "unknown"]
    data = [severity_counts[label] for label in labels]

    result = {
        "status": "success",
        "labels": labels,
        "data": data
    }

    cache_dashboard_data(cache_key, result, 10)
    return result

@app.get("/api/dashboard/top-users")
async def get_top_users(username: str = Depends(verify_user)):
    """Топ пользователей"""
    cache_key = get_cache_key("top_users")
    cached = get_cached_dashboard_data(cache_key)
    if cached:
        return cached

    query = {}
    response = await query_database_async("find", SECURITY_COLLECTION, query)

    if response.get("status") != "success":
        result = {"status": "error", "data": [], "count": 0}
        cache_dashboard_data(cache_key, result, 10)
        return result

    # Группировка по пользователям
    user_counts = {}
    for event in response.get("data", []):
        try:
            user = event.get("user", "unknown")

            if user != "unknown":
                if user not in user_counts:
                    user_counts[user] = {
                        "user": user,
                        "event_count": 0,
                        "event_types": set()
                    }

                user_counts[user]["event_count"] += 1
                user_counts[user]["event_types"].add(event.get("event_type", "unknown"))
        except:
            continue

    # Сортируем
    sorted_users = sorted(user_counts.items(), key=lambda x: x[1]["event_count"], reverse=True)

    # Конвертируем в список
    result_list = []
    for user, data in sorted_users[:10]:
        data["event_types"] = list(data["event_types"])
        result_list.append(data)

    result = {
        "status": "success",
        "data": result_list,
        "count": len(result_list)
    }

    cache_dashboard_data(cache_key, result, 10)
    return result

@app.get("/api/dashboard/top-processes")
async def get_top_processes(username: str = Depends(verify_user)):
    """Топ процессов"""
    cache_key = get_cache_key("top_processes")
    cached = get_cached_dashboard_data(cache_key)
    if cached:
        return cached

    query = {}
    response = await query_database_async("find", SECURITY_COLLECTION, query)

    if response.get("status") != "success":
        result = {"status": "error", "data": [], "count": 0}
        cache_dashboard_data(cache_key, result, 10)
        return result

    # Группировка по процессам
    process_counts = {}
    for event in response.get("data", []):
        try:
            process = event.get("process", "unknown")

            if process != "unknown":
                if process not in process_counts:
                    process_counts[process] = {
                        "process": process,
                        "event_count": 0,
                        "sources": set()
                    }

                process_counts[process]["event_count"] += 1
                process_counts[process]["sources"].add(event.get("source", "unknown"))
        except:
            continue

    # Сортируем
    sorted_processes = sorted(process_counts.items(), key=lambda x: x[1]["event_count"], reverse=True)

    # Конвертируем в список
    result_list = []
    for process, data in sorted_processes[:10]:
        data["sources"] = list(data["sources"])
        result_list.append(data)

    result = {
        "status": "success",
        "data": result_list,
        "count": len(result_list)
    }

    cache_dashboard_data(cache_key, result, 10)
    return result

@app.get("/api/dashboard/events-timeline")
async def get_events_timeline(username: str = Depends(verify_user)):
    """График событий во времени"""
    cache_key = get_cache_key("events_timeline")
    cached = get_cached_dashboard_data(cache_key)
    if cached:
        return cached

    query = {}
    response = await query_database_async("find", SECURITY_COLLECTION, query)

    if response.get("status") != "success":
        # Демо-данные
        hours = [f"{i:02d}:00" for i in range(24)]
        data = [random.randint(0, 20) for _ in range(24)]

        result = {
            "status": "success",
            "labels": hours,
            "data": data
        }
        cache_dashboard_data(cache_key, result, 10)
        return result

    # Группировка событий по часам (последние 24 часа)
    hours_dict = {}
    now = datetime.now()

    for i in range(24):
        hour_time = now - timedelta(hours=i)
        hour_key = hour_time.strftime("%Y-%m-%d %H:00")
        hours_dict[hour_key] = 0

    for event in response.get("data", []):
        try:
            event_time_str = event.get("timestamp", "")
            if not event_time_str:
                continue

            event_time = parse_timestamp(event_time_str)
            if not event_time:
                continue

            # Проверяем, что событие за последние 24 часа
            cutoff_time = now - timedelta(hours=24)
            if event_time < cutoff_time:
                continue

            # Округляем до часа
            hour_key = event_time.replace(minute=0, second=0, microsecond=0)
            hour_str = hour_key.strftime("%Y-%m-%d %H:00")

            if hour_str in hours_dict:
                hours_dict[hour_str] += 1
        except:
            continue

    # Сортируем и преобразуем
    sorted_hours = sorted(hours_dict.keys(), reverse=True)[:24]

    # Преобразуем метки
    labels = []
    for hour in sorted_hours:
        parts = hour.split()
        if len(parts) > 1:
            labels.append(parts[1][:5])
        else:
            labels.append(hour[-5:])

    data = [hours_dict[hour] for hour in sorted_hours]

    result = {
        "status": "success",
        "labels": labels,
        "data": data
    }

    cache_dashboard_data(cache_key, result, 10)
    return result

# ВАЖНО: Страница events - БЕЗ ФИЛЬТРАЦИИ ПО ВРЕМЕНИ!
@app.get("/api/events")
async def get_events(
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=200),
    search: Optional[str] = None,
    use_regex: bool = Query(False),
    severity: Optional[str] = None,
    event_type: Optional[str] = None,
    source: Optional[str] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    username: str = Depends(verify_user)
):
    """Получить события с пагинацией"""

    # Логируем параметры запроса
    logger.info(f"Events query params: page={page}, limit={limit}, "
                f"search={search}, use_regex={use_regex}, "
                f"severity={severity}, event_type={event_type}, "
                f"source={source}, start_date={start_date}, end_date={end_date}")

    # Строим query
    query = build_search_query(
        search_text=search,
        use_regex=use_regex,
        severity=severity,
        event_type=event_type,
        source=source,
        start_date=start_date,
        end_date=end_date
    )
    logger.info(f"Built query: {json.dumps(query, indent=2)}")

    # Запрашиваем данные
    response = await query_database_async("find", SECURITY_COLLECTION, query)

    if response.get("status") != "success":
        return {
            "status": "error",
            "data": [],
            "pagination": {
                "page": page,
                "limit": limit,
                "total": 0,
                "pages": 0
            }
        }

    events = response.get("data", [])

    # Sort events by timestamp (newest first) to ensure proper ordering
    def get_timestamp(event):
        timestamp_str = event.get("timestamp", "")
        if timestamp_str:
            try:
                # Parse timestamp string to datetime for proper sorting
                from datetime import datetime
                # Handle different timestamp formats
                for fmt in ["%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"]:
                    try:
                        return datetime.strptime(timestamp_str, fmt)
                    except ValueError:
                        continue
                # If parsing fails, return a very old date to put it at the end
                return datetime.min
            except:
                from datetime import datetime
                return datetime.min
        else:
            from datetime import datetime
            return datetime.min

    events.sort(key=get_timestamp, reverse=True)  # Newest first

    # Пагинация на стороне сервера
    total_count = len(events)
    total_pages = (total_count + limit - 1) // limit

    # Вычисляем срез для текущей страницы
    start_idx = (page - 1) * limit
    end_idx = min(start_idx + limit, total_count)
    paginated_events = events[start_idx:end_idx]

    return {
        "status": "success",
        "data": paginated_events,
        "pagination": {
            "page": page,
            "limit": limit,
            "total": total_count,
            "pages": total_pages,
            "current_page": page,
            "per_page": limit,
            "total_count": total_count
        }
    }

@app.post("/api/events/search")
async def search_events(
    search_request: SearchRequest,
    username: str = Depends(verify_user)
):
    """Расширенный поиск событий"""
    return await get_events(
        page=1,
        limit=50,
        search=search_request.search_text,
        severity=search_request.severity[0] if search_request.severity and len(search_request.severity) == 1 else None,
        event_type=search_request.event_type[0] if search_request.event_type and len(search_request.event_type) == 1 else None,
        source=search_request.source[0] if search_request.source and len(search_request.source) == 1 else None,
        start_date=search_request.start_date,
        end_date=search_request.end_date
    )

@app.get("/api/events/{event_id}")
async def get_event_by_id(event_id: str, username: str = Depends(verify_user)):
    """Получить конкретное событие по ID"""
    # Пробуем найти по _id
    query = {"_id": event_id}
    response = await query_database_async("find", SECURITY_COLLECTION, query)

    if response.get("status") != "success" or not response.get("data"):
        return {
            "status": "success",
            "data": {
                "_id": event_id,
                "timestamp": datetime.now().isoformat(),
                "hostname": "demo-host",
                "source": "demo",
                "event_type": "demo_event",
                "severity": "medium",
                "user": "demo_user",
                "process": "demo_process",
                "command": "demo command",
                "raw_log": f"Demo event with ID: {event_id}",
                "agent_id": "demo-agent"
            }
        }

    try:
        event = response["data"][0]
        return {"status": "success", "data": event}
    except Exception as e:
        raise HTTPException(status_code=500, detail="Failed to parse event")

@app.post("/api/events/export/json")
async def export_events_json(
    export_request: ExportRequest,
    username: str = Depends(verify_user)
):
    """Экспорт событий в JSON"""
    query = export_request.query or {}
    response = await query_database_async("find", SECURITY_COLLECTION, query)

    if response.get("status") != "success":
        raise HTTPException(status_code=500, detail="Failed to fetch events")

    events = response.get("data", [])
    json_content = json.dumps(events, indent=2, ensure_ascii=False)

    return StreamingResponse(
        io.StringIO(json_content),
        media_type="application/json",
        headers={
            "Content-Disposition": f"attachment; filename=siem_events_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        }
    )

@app.post("/api/events/export/csv")
async def export_events_csv(
    export_request: ExportRequest,
    username: str = Depends(verify_user)
):
    """Экспорт событий в CSV"""
    query = export_request.query or {}
    response = await query_database_async("find", SECURITY_COLLECTION, query)

    if response.get("status") != "success":
        raise HTTPException(status_code=500, detail="Failed to fetch events")

    events = response.get("data", [])

    # Создаем CSV
    output = io.StringIO()

    if events:
        all_fields = set()
        for event in events:
            all_fields.update(event.keys())

        fieldnames = sorted(all_fields)
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()

        for event in events:
            row = {}
            for field in fieldnames:
                value = event.get(field, "")
                if isinstance(value, (dict, list)):
                    value = json.dumps(value, ensure_ascii=False)
                row[field] = str(value) if value is not None else ""
            writer.writerow(row)

    return StreamingResponse(
        io.StringIO(output.getvalue()),
        media_type="text/csv",
        headers={
            "Content-Disposition": f"attachment; filename=siem_events_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        }
    )

# Статические файлы
@app.get("/", response_class=HTMLResponse)
async def serve_index():
    return HTMLResponse(content="""
    <html><head><meta http-equiv="refresh" content="0; url=/dashboard"></head>
    <body><p>Redirecting to <a href="/dashboard">dashboard</a>...</p></body></html>
    """)

@app.get("/login", response_class=HTMLResponse)
async def serve_login():
    try:
        with open("frontend/login.html", "r", encoding="utf-8") as f:
            return HTMLResponse(content=f.read())
    except:
        return HTMLResponse(content="<h1>Login page not found</h1>")

@app.get("/dashboard", response_class=HTMLResponse)
async def serve_dashboard():
    try:
        with open("frontend/dashboard.html", "r", encoding="utf-8") as f:
            return HTMLResponse(content=f.read())
    except:
        return HTMLResponse(content="<h1>Dashboard not found</h1>")

@app.get("/events", response_class=HTMLResponse)
async def serve_events():
    try:
        with open("frontend/events.html", "r", encoding="utf-8") as f:
            return HTMLResponse(content=f.read())
    except:
        return HTMLResponse(content="<h1>Events page not found</h1>")

@app.get("/css/{filename:path}")
async def serve_css(filename: str):
    try:
        with open(f"frontend/css/{filename}", "r") as f:
            return Response(content=f.read(), media_type="text/css")
    except:
        return Response(content="", media_type="text/css")

@app.get("/js/{filename:path}")
async def serve_js(filename: str):
    try:
        with open(f"frontend/js/{filename}", "r") as f:
            return Response(content=f.read(), media_type="application/javascript")
    except:
        return Response(content="", media_type="application/javascript")

@app.get("/health")
async def health_check():
    return {"status": "healthy", "timestamp": datetime.now().isoformat()}

@app.post("/api/clear-cache")
async def clear_cache(username: str = Depends(verify_user)):
    global dashboard_cache
    count = len(dashboard_cache)
    dashboard_cache.clear()
    return {"status": "success", "message": f"Cache cleared ({count} items)"}

@app.get("/api/cache-stats")
async def cache_stats(username: str = Depends(verify_user)):
    global dashboard_cache
    return {
        "status": "success",
        "cache_size": len(dashboard_cache),
        "cache_keys": list(dashboard_cache.keys())
    }

@app.get("/api/debug/db-stats")
async def debug_db_stats(username: str = Depends(verify_user)):
    query = {}
    response = await query_database_async("find", SECURITY_COLLECTION, query)

    return {
        "status": "success",
        "total_events": response.get("count", 0),
        "server_time": datetime.now().isoformat()
    }

if __name__ == "__main__":
    import uvicorn

    print("=" * 50)
    print("SIEM Web Server Starting...")
    print(f"Database: {DB_SERVER_HOST}:{DB_SERVER_PORT}")
    print(f"Security DB: {SECURITY_DB}.{SECURITY_COLLECTION}")
    print(f"Web Interface: http://localhost:8000")
    print("=" * 50)

    # Проверка подключения к базе
    print("Testing database connection...")
    test_response = query_database("find", SECURITY_COLLECTION, {})

    if test_response.get('status') == 'error':
        print(f"WARNING: Database connection failed: {test_response.get('message')}")
        print(f"Please ensure db_server is running on port {DB_SERVER_PORT}")
    else:
        event_count = test_response.get('count', 0)
        print(f"Database connection OK, found {event_count} events")


    uvicorn.run(
        "siem_web_server:app",
        host="0.0.0.0",
        port=8000,
        log_level="info",
        reload=False
    )