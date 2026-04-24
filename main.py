#!/usr/bin/env python3
"""
LogScan — CLI утилита для анализа лог-файлов и проверки угроз

Usage:
    python main.py -log-file logs/sample.log -api-key YOUR_KEY -output report.json -format json
    python main.py -log-file logs/sample.log --mock -format csv
"""

import argparse
import logging
import sys
from pathlib import Path
from datetime import datetime

# Импорт модулей
from modules.log_parser import LogParser
from modules.virustotal import VirusTotalChecker
from modules.report_generator import ReportGenerator

# ═══════════════════════════════════════════════════════════════
# НАСТРОЙКА ЛОГИРОВАНИЯ
# ═══════════════════════════════════════════════════════════════

def setup_logging(verbose: bool = False):
    """Настройка логгирования"""
    level = logging.DEBUG if verbose else logging.INFO
    
    # Создаём директорию для логов
    Path("logs").mkdir(exist_ok=True)
    
    logging.basicConfig(
        level=level,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.FileHandler(f"logs/logscan_{datetime.now().strftime('%Y%m%d')}.log"),
            logging.StreamHandler(sys.stdout)
        ]
    )
    
    return logging.getLogger(__name__)

# ═══════════════════════════════════════════════════════════════
# CLI АРГУМЕНТЫ
# ═══════════════════════════════════════════════════════════════

def parse_arguments():
    """Парсинг аргументов командной строки"""
    parser = argparse.ArgumentParser(
        description='🛡️ LogScan — Анализ лог-файлов и проверка угроз через VirusTotal',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Примеры использования:
  %(prog)s -log-file logs/sample.log -api-key VT_KEY -format json
  %(prog)s -log-file logs/sample.log --mock -format csv
  %(prog)s -log-file logs/sample.log -output my_report.json -format json
        """
    )
    
    parser.add_argument(
        '-log-file', '--log-file',
        required=True,
        help='Путь к лог-файлу для анализа'
    )
    
    parser.add_argument(
        '-api-key', '--api-key',
        help='API-ключ VirusTotal (опционально, можно использовать --mock)'
    )
    
    parser.add_argument(
        '-output', '--output',
        help='Путь к файлу отчёта (по умолчанию: output/logscan_report_*.ext)'
    )
    
    parser.add_argument(
        '-format', '--format',
        choices=['csv', 'json', 'both'],
        default='json',
        help='Формат отчёта (по умолчанию: json)'
    )
    
    parser.add_argument(
        '--mock',
        action='store_true',
        help='Использовать mock-режим (без реальных API запросов)'
    )
    
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Подробный вывод (debug режим)'
    )
    
    return parser.parse_args()

# ═══════════════════════════════════════════════════════════════
# ОСНОВНАЯ ЛОГИКА
# ═══════════════════════════════════════════════════════════════

def main():
    """Точка входа"""
    args = parse_arguments()
    logger = setup_logging(args.verbose)
    
    print("\n" + "="*60)
    print("🛡️  LogScan — Security Log Analyzer")
    print("="*60)
    print(f"📅 Дата: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("="*60)
    
    # 1. Проверка конфигурации
    if not args.mock and not args.api_key:
        print("\n⚠️  API-ключ не указан. Используйте --mock для тестирования")
        print("   или укажите -api-key YOUR_VT_KEY")
        print("\n💡 Запуск в mock-режиме...")
        args.mock = True
    
    # 2. Парсинг лог-файла
    print(f"\n📁 Лог-файл: {args.log_file}")
    parser = LogParser(args.log_file)
    artifacts = parser.extract_artifacts()
    
    if not artifacts:
        print("❌ Артефакты не найдены или ошибка чтения файла")
        sys.exit(1)
    
    stats = parser.get_statistics()
    print(f"✅ Извлечено артефактов: {stats['total']}")
    print(f"   • IP-адреса: {stats['ip_count']}")
    print(f"   • SHA256: {stats['sha256_count']}")
    print(f"   • MD5: {stats['md5_count']}")
    
    # 3. Проверка через VirusTotal
    print(f"\n🔍 Проверка через VirusTotal...")
    print(f"   Режим: {'MOCK (тестовый)' if args.mock else 'LIVE (API)'}")
    
    checker = VirusTotalChecker(api_key=args.api_key, use_mock=args.mock)
    results = checker.check_artifacts(artifacts)
    
    # 4. Генерация отчёта
    print(f"\n📊 Генерация отчёта...")
    generator = ReportGenerator()
    
    output_files = []
    
    if args.format in ('csv', 'both'):
        csv_file = generator.generate_csv(results, args.output if args.output and args.output.endswith('.csv') else None)
        output_files.append(csv_file)
        print(f"   ✅ CSV: {csv_file}")
    
    if args.format in ('json', 'both'):
        json_file = generator.generate_json(results, args.output if args.output and args.output.endswith('.json') else None)
        output_files.append(json_file)
        print(f"   ✅ JSON: {json_file}")
    
    # 5. Вывод сводки
    summary = generator.generate_summary(results)
    print(summary)
    
    # 6. Итоги
    print("\n" + "="*60)
    print("✅ АНАЛИЗ ЗАВЕРШЁН")
    print("="*60)
    print(f"📁 Отчёты сохранены:")
    for f in output_files:
        print(f"   • {f}")
    print("="*60 + "\n")
    
    # Возвращаем код выхода на основе угроз
    malicious_count = sum(1 for r in results if r.get('malicious', 0) > 0)
    if malicious_count > 0:
        print(f"🚨 ОБНАРУЖЕНО УГРОЗ: {malicious_count}")
        return 1  # Ненулевой код для CI/CD
    
    return 0

# ═══════════════════════════════════════════════════════════════
# ЗАПУСК
# ═══════════════════════════════════════════════════════════════

if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n⚠️  Прервано пользователем")
        sys.exit(130)
    except Exception as e:
        logging.error(f"Критическая ошибка: {e}")
        sys.exit(1)
