#include "event_processor.h"
#include "siem_agent.h"
#include <iostream>
#include <iomanip>
#include <chrono>
#include <sstream>
#include <regex>
#include <ctime>
#include <cstring>
#include <algorithm>
#include <unistd.h>

using namespace std;

EventProcessor::EventProcessor(const Vector<string>& filters) 
    : exclude_patterns(filters) {
}

string generateEventId(const SecurityEvent& event) {
    string unique_str = event.timestamp + event.source + event.raw_log;
    
    size_t hash = 0;
    for (char c : unique_str) {
        hash = hash * 31 + c;
    }
    
    return "evt_" + to_string(hash);
}

SecurityEvent EventProcessor::processLogLine(const string& source, 
                                           const string& log_line,
                                           const string& agent_id) {
    SecurityEvent event;
    
    if (shouldExclude(log_line)) {
        return event; 
    }
    cout << "\n[PROCESS_LOG] ==================================" << endl;
    cout << "[PROCESS_LOG] Source: " << source << endl;
    cout << "[PROCESS_LOG] Line: " << log_line.substr(0, 150) << endl;
    
    cout << "[PROCESS_LOG] Processing: source=" << source 
         << ", line='" << log_line.substr(0, 100) << "'" << endl;
    
    // Сначала устанавливаем общие поля
    event.source = source;
    event.agent_id = agent_id;
    event.raw_log = log_line;
    
    char hostname[256];
    gethostname(hostname, sizeof(hostname));
    event.hostname = hostname;
    
    // ВСЕГДА генерируем timestamp ПРИ ОБРАБОТКЕ
    auto now = chrono::system_clock::now();
    auto time_t_now = chrono::system_clock::to_time_t(now);
    stringstream ss;
    ss << put_time(gmtime(&time_t_now), "%Y-%m-%dT%H:%M:%SZ");
    event.timestamp = ss.str();
    cout << "[PROCESS_LOG] Generated timestamp: " << event.timestamp << endl;
    
    // Обрабатываем специальные источники
    if (source == "auditd") {
        processAuditdDetails(log_line, event);
    } else if (source == "syslog" || source == "auth") {
        processSyslogDetails(log_line, event);
    } else if (source == "bash_history" || source == "bash_history_user") { 
        string username = "unknown";
        if (source == "bash_history") username = "root";
        else if (source == "bash_history_user") username = "user"; 
        
        processBashHistoryDetails(log_line, event, username);
    }
    
    // Если не определились поля - устанавливаем по умолчанию
    if (event.event_type.empty()) {
        event.event_type = determineEventType(source, log_line);
    }
    
    if (event.severity.empty()) {
        event.severity = determineSeverity(event.event_type, log_line);
    }
    
    if (event.user.empty()) {
        event.user = extractUser(log_line);
    }
    
    if (event.process.empty()) {
        event.process = extractProcess(log_line);
    }
    
    if (event.command.empty()) {
        event.command = extractCommand(log_line);
    }
    
    cout << "[PROCESS_LOG] Final: type=" << event.event_type 
         << ", severity=" << event.severity 
         << ", timestamp=" << event.timestamp << endl;
    cout << "[PROCESS_LOG] ==================================\n" << endl;
    cout << "[PROCESS_LOG] Result: timestamp=" << event.timestamp 
         << ", type=" << event.event_type 
         << ", severity=" << event.severity << endl;
    
    return event;
}

void EventProcessor::processAuditdDetails(const string& log_line, SecurityEvent& event) {
    cout << "[AUDITD] Processing details. Event timestamp is: " << event.timestamp << endl;
    
    // НЕ парсим timestamp из audit лога!
    // Только извлекаем другие поля
    
    event.event_type = extractAuditdField(log_line, "type");
    if (event.event_type.empty()) {
        event.event_type = determineEventType("auditd", log_line);
    }
    
    event.user = extractAuditdField(log_line, "auid");
    if (event.user.empty() || event.user == "unset") {
        event.user = extractAuditdField(log_line, "uid");
    }
    
    event.process = extractAuditdField(log_line, "exe");
    event.command = extractAuditdField(log_line, "cmd");
    
    event.severity = determineSeverity(event.event_type, log_line);
    
    cout << "[AUDITD] Result: type=" << event.event_type 
         << ", user=" << event.user 
         << ", process=" << event.process << endl;
    
    // НИКАКОГО event.timestamp = ... здесь!
}

void EventProcessor::processSyslogDetails(const string& log_line, SecurityEvent& event) {
    cout << "[SYSLOG] Processing details. Event timestamp is: " << event.timestamp << endl;
    
    // НИКАКОГО ПАРСИНГА TIMESTAMP ИЗ ЛОГА!
    // event.timestamp уже установлен как текущее время в processLogLine
    
    // Только парсим процесс, pid и сообщение
    // Формат: timestamp hostname process[pid]: message
    regex syslog_regex("^[^ ]+\\s+(\\S+)\\s+(\\S+?)\\[(\\d+)\\]:\\s+(.*)$");
    smatch match;
    
    if (regex_search(log_line, match, syslog_regex) && match.size() > 4) {
        string log_hostname = match[1].str();
        event.process = match[2].str();
        string pid = match[3].str();
        string message = match[4].str();
        
        event.event_type = determineEventType("syslog", message);
        event.severity = determineSeverity(event.event_type, message);
        event.user = extractUser(message);
        event.command = extractCommand(message);
        
        cout << "[SYSLOG] Parsed: process=" << event.process 
             << ", pid=" << pid 
             << ", type=" << event.event_type << endl;
    } else {
        // Fallback - парсим всю строку
        event.event_type = determineEventType("syslog", log_line);
        event.severity = determineSeverity(event.event_type, log_line);
        cout << "[SYSLOG] Could not parse format, using fallback" << endl;
    }
    
    // НИКАКОГО event.timestamp = ... здесь!
}

// Вспомогательная функция для bash history
void EventProcessor::processBashHistoryDetails(const string& log_line, 
                                               SecurityEvent& event,
                                               const string& username) {
    cout << "[BASH_HISTORY] Processing: " << log_line << endl;
    
    if (log_line.empty()) {
        return;
    }
    
    event.user = username.empty() ? "unknown" : username;
    event.event_type = "shell_command";
    event.severity = determineSeverity("shell_command", log_line); 
    event.process = "bash";
    event.command = log_line;
}

// Удалите старые функции processAuditdLog, processSyslog, processBashHistory
// или замените их на эти вспомогательные

bool EventProcessor::shouldExclude(const string& log_line) {
    for (size_t i = 0; i < exclude_patterns.size(); i++) {
        if (log_line.find(exclude_patterns[i]) != string::npos) {
            return true;
        }
    }
    return false;
}

string EventProcessor::determineEventType(const string& source, const string& log_line) {
    cout << "[DEBUG][determineEventType] Source: " << source << ", line: " << log_line.substr(0, 100) << endl;
    
    cout << "[DEBUG][determineEventType] Source: " << source << endl;
    
    if (source == "auditd") {
        // Извлекаем type= из лога auditd
        size_t type_pos = log_line.find("type=");
        if (type_pos != string::npos) {
            size_t space_pos = log_line.find(" ", type_pos);
            if (space_pos != string::npos) {
                string audit_type = log_line.substr(type_pos + 5, space_pos - (type_pos + 5));
                cout << "[DEBUG] Auditd event type: " << audit_type << endl;
                return audit_type; // Возвращаем SYSCALL, AVC, USER_ACCT и т.д.
            }
        }
        
        // Fallback для auditd
        if (log_line.find("USER_LOGIN") != string::npos) return "USER_LOGIN";
        if (log_line.find("USER_CMD") != string::npos) return "USER_CMD";
        if (log_line.find("SYSCALL") != string::npos) return "SYSCALL";
        if (log_line.find("EXECVE") != string::npos) return "EXECVE";
        if (log_line.find("PROCTITLE") != string::npos) return "PROCTITLE";
        if (log_line.find("PATH") != string::npos) return "PATH";
        return "audit_event";
    }
    else if (source == "syslog" || source == "auth") {
        string line_lower = log_line;
        transform(line_lower.begin(), line_lower.end(), line_lower.begin(), ::tolower);
        
        cout << "[DEBUG][determineEventType] Lowercase line: " << line_lower.substr(0, 150) << endl;
        
        // Проверяем различные паттерны
        if (line_lower.find("failed password") != string::npos) {
            cout << "[DEBUG] Found: failed_login" << endl;
            return "failed_login";
        }
        if (line_lower.find("accepted password") != string::npos) {
            cout << "[DEBUG] Found: successful_login" << endl;
            return "successful_login";
        }
        if (line_lower.find("invalid user") != string::npos) {
            cout << "[DEBUG] Found: invalid_user" << endl;
            return "invalid_user";
        }
        if (line_lower.find("sudo:") != string::npos) {
            cout << "[DEBUG] Found: sudo_command" << endl;
            return "sudo_command";
        }
        if (line_lower.find("session opened") != string::npos) {
            cout << "[DEBUG] Found: session_opened" << endl;
            return "session_opened";
        }
        if (line_lower.find("session closed") != string::npos) {
            cout << "[DEBUG] Found: session_closed" << endl;
            return "session_closed";
        }
        if (line_lower.find("authentication failure") != string::npos) {
            cout << "[DEBUG] Found: auth_failure" << endl;
            return "auth_failure";
        }
        if (line_lower.find("sshd") != string::npos) {
            cout << "[DEBUG] Found: ssh_event" << endl;
            return "ssh_event";
        }
        
        cout << "[DEBUG] No specific pattern found, defaulting to system_event" << endl;
        return "system_event";
    }
    else if (source.find("bash_history") != string::npos) {
        return "shell_command";
    }
    
    cout << "[DEBUG] Unknown source, defaulting to unknown" << endl;
    return "unknown";
}

string EventProcessor::determineSeverity(const string& event_type, const string& log_line) {
    cout << "[DEBUG][determineSeverity] Event type: " << event_type << ", line: " << log_line.substr(0, 100) << endl;
    
    // Высокая критичность
    if (event_type == "failed_login" || 
        event_type == "auth_failure" ||
        event_type == "invalid_user" ||
        event_type == "brute_force") {
        cout << "[DEBUG] Severity: high (security issue)" << endl;
        return "high";
    }
    
    // Для auditd событий
    if (event_type == "SYSCALL" || 
        event_type == "EXECVE" ||
        event_type == "PROCTITLE" ||
        event_type == "USER_ACCT" ||
        event_type == "USER_CMD" ||
        event_type == "USER_LOGIN") {
        cout << "[DEBUG] Severity: medium (audit event)" << endl;
        return "medium";
    }
    
    // Для AVC (AppArmor/SELinux) - может быть high или medium
    if (event_type == "AVC") {
        cout << "[DEBUG] Severity: medium (AVC/AppArmor event)" << endl;
        return "medium";
    }
    
    // Средняя критичность
    if (event_type == "sudo_command" || 
        event_type == "user_login" ||
        event_type == "command_execution" ||
        event_type == "system_call" ||
        event_type == "ssh_event" ||
        event_type == "session_opened" ||
        event_type == "session_closed") {
        cout << "[DEBUG] Severity: medium" << endl;
        return "medium";
    }
    
    // shell_command - проверяем содержимое
    if (event_type == "shell_command") {
        string line_lower = log_line;
        transform(line_lower.begin(), line_lower.end(), line_lower.begin(), ::tolower);
        
        if (line_lower.find("sudo") != string::npos ||
            line_lower.find("rm -rf") != string::npos ||
            line_lower.find("chmod 777") != string::npos ||
            line_lower.find("/etc/shadow") != string::npos ||
            line_lower.find("passwd") != string::npos) {
            cout << "[DEBUG] Shell command severity: medium (dangerous command)" << endl;
            return "medium";
        }
        cout << "[DEBUG] Shell command severity: low" << endl;
        return "low";
    }
    
    // Низкая критичность по умолчанию
    cout << "[DEBUG] Severity: low (default)" << endl;
    return "low";
}

string EventProcessor::extractUser(const string& log_line) {
    // Пробуем найти в sshd логах
    if (log_line.find("sshd") != string::npos) {
        // Формат: "Failed password for root from..."
        size_t for_pos = log_line.find("for ");
        if (for_pos != string::npos) {
            size_t from_pos = log_line.find(" from ", for_pos);
            if (from_pos != string::npos) {
                string user = log_line.substr(for_pos + 4, from_pos - (for_pos + 4));
                return user;
            }
        }
        
        // Формат: "Accepted password for root"
        size_t accepted_pos = log_line.find("Accepted password for ");
        if (accepted_pos != string::npos) {
            size_t space_pos = log_line.find(" ", accepted_pos + 22);
            if (space_pos != string::npos) {
                return log_line.substr(accepted_pos + 22, space_pos - (accepted_pos + 22));
            }
        }
    }

    
    regex auditd_user_regex("\\b(?:auid|uid)=(\\S+)");
    smatch match;
    if (regex_search(log_line, match, auditd_user_regex) && match.size() > 1) {
        string user = match[1].str();
        if (user != "unset" && user != "-1") {
            return user;
        }
    }
    
    regex syslog_user_regex("user=(\\S+)");
    if (regex_search(log_line, match, syslog_user_regex) && match.size() > 1) {
        return match[1].str();
    }
    
    if (log_line.find("sudo:") != string::npos) {
        regex sudo_user_regex("sudo:\\s+(\\S+)");
        if (regex_search(log_line, match, sudo_user_regex) && match.size() > 1) {
            return match[1].str();
        }
    }
    
    return "unknown";
}

string EventProcessor::extractProcess(const string& log_line) {
    regex auditd_exe_regex("\\bexe=\"([^\"]+)\"");
    smatch match;
    if (regex_search(log_line, match, auditd_exe_regex) && match.size() > 1) {
        string exe = match[1].str();
        size_t last_slash = exe.find_last_of('/');
        if (last_slash != string::npos) {
            return exe.substr(last_slash + 1);
        }
        return exe;
    }
    
    regex syslog_process_regex("(\\S+?)\\[\\d+\\]:");
    if (regex_search(log_line, match, syslog_process_regex) && match.size() > 1) {
        return match[1].str();
    }
    
    return "unknown";
}

string EventProcessor::extractCommand(const string& log_line) {
    regex auditd_cmd_regex("\\bcmd=\"([^\"]+)\"");
    smatch match;
    if (regex_search(log_line, match, auditd_cmd_regex) && match.size() > 1) {
        return match[1].str();
    }
    
    if (log_line.find("/.bash_history") != string::npos) {
        return log_line;
    }
    
    if (log_line.find("COMMAND=") != string::npos) {
        size_t start = log_line.find("COMMAND=") + 8;
        size_t end = log_line.find(" ", start);
        if (end == string::npos) end = log_line.length();
        return log_line.substr(start, end - start);
    }
    
    return "";
}

string EventProcessor::extractAuditdField(const string& log_line, const string& field) {
    string pattern = "\\b" + field + "=([^\\s\"]+|\"[^\"]+\")";
    regex field_regex(pattern);
    smatch match;
    
    if (regex_search(log_line, match, field_regex) && match.size() > 1) {
        string value = match[1].str();
        if (value.length() >= 2 && value[0] == '"' && value[value.length()-1] == '"') {
            value = value.substr(1, value.length() - 2);
        }
        return value;
    }
    
    return "";
}

string EventProcessor::normalizeTimestamp(const string& timestamp) {
    cout << "[NORMALIZE] Input: '" << timestamp << "'" << endl;
    
    if (timestamp.empty()) {
        time_t now = time(nullptr);
        struct tm* gm_time = gmtime(&now);
        char buffer[100];
        strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", gm_time);
        return string(buffer);
    }
    
    // Уже правильный ISO формат с Z?
    if (timestamp.length() >= 20 && timestamp[4] == '-' && timestamp[7] == '-' && 
        timestamp[10] == 'T' && timestamp[13] == ':' && timestamp[16] == ':' &&
        timestamp[19] == 'Z') {
        cout << "[NORMALIZE] Already ISO with Z" << endl;
        return timestamp;
    }
    
    // ISO с часовым поясом? (2025-12-28T00:22:24.289115+07:00)
    if (timestamp.length() >= 25 && timestamp.find('+') != string::npos) {
        size_t plus_pos = timestamp.find('+');
        if (plus_pos != string::npos && plus_pos > 19) {
            cout << "[NORMALIZE] ISO with timezone, converting to UTC" << endl;
            // TODO: Здесь нужно правильно конвертировать часовой пояс
            // Пока просто обрезаем часовой пояс и добавляем Z
            string datetime_part = timestamp.substr(0, plus_pos);
            // Убираем миллисекунды если есть
            size_t dot_pos = datetime_part.find('.');
            if (dot_pos != string::npos) {
                datetime_part = datetime_part.substr(0, dot_pos);
            }
            return datetime_part + "Z";
        }
    }
    
    // ISO формат без Z и без часового пояса? (2025-12-28T10:30:00)
    if (timestamp.length() >= 19 && timestamp[4] == '-' && timestamp[7] == '-' && 
        timestamp[10] == 'T' && timestamp[13] == ':' && timestamp[16] == ':') {
        cout << "[NORMALIZE] ISO without Z/timezone, adding Z" << endl;
        return timestamp + "Z";
    }
    
    // Epoch с точкой (1703831400.123)
    if (timestamp.find('.') != string::npos) {
        try {
            double epoch = stod(timestamp);
            time_t t = static_cast<time_t>(epoch);
            struct tm* gm_time = gmtime(&t);
            char buffer[100];
            strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", gm_time);
            cout << "[NORMALIZE] Epoch decimal -> " << buffer << endl;
            return string(buffer);
        } catch (...) {
            // continue
        }
    }
    
    // Epoch целое
    if (!timestamp.empty() && isdigit(timestamp[0])) {
        try {
            time_t t = static_cast<time_t>(stoll(timestamp));
            struct tm* gm_time = gmtime(&t);
            char buffer[100];
            strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", gm_time);
            cout << "[NORMALIZE] Epoch integer -> " << buffer << endl;
            return string(buffer);
        } catch (...) {
            // continue
        }
    }
    
    // Старый syslog формат (Dec 28 10:27:09)
    struct tm tm_time = {};
    if (strptime(timestamp.c_str(), "%b %d %H:%M:%S", &tm_time)) {
        time_t now = time(nullptr);
        struct tm* current_tm = localtime(&now);
        
        tm_time.tm_year = current_tm->tm_year;
        tm_time.tm_mon = current_tm->tm_mon;
        tm_time.tm_isdst = -1;
        
        time_t event_time = mktime(&tm_time);
        
        // Если в будущем - значит прошлый год
        if (event_time > now) {
            tm_time.tm_year = current_tm->tm_year - 1;
            event_time = mktime(&tm_time);
        }
        
        struct tm* gm_time = gmtime(&event_time);
        char buffer[100];
        strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", gm_time);
        cout << "[NORMALIZE] Old syslog -> " << buffer << endl;
        return string(buffer);
    }
    
    // Fallback: текущее время
    time_t now = time(nullptr);
    struct tm* gm_time = gmtime(&now);
    char buffer[100];
    strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", gm_time);
    cout << "[NORMALIZE] Fallback -> " << buffer << endl;
    return string(buffer);
}