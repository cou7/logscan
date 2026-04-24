# 🛡️ LogScan — Security Log Analyzer

CLI-утилита для автоматизированного анализа лог-файлов и проверки потенциальных угроз через VirusTotal API.

## 📋 Описание

LogScan автоматически:
- Извлекает IP-адреса и хэши файлов из лог-файлов
- Проверяет артефакты через VirusTotal API
- Генерирует отчёты в CSV/JSON форматах
- Логирует все события для аудита

## 🚀 Установка

```bash
# 1. Клонируйте репозиторий
git clone <your-repo-url>
cd logscan

# 2. Создайте виртуальное окружение
python3 -m venv venv
source venv/bin/activate  # Linux/Mac
# или
venv\Scripts\activate  # Windows

# 3. Установите зависимости
pip install -r requirements.txt
