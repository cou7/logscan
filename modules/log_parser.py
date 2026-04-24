#!/usr/bin/env python3
"""
Log Parser Module
Извлечение IP-адресов и SHA256-хэшей из лог-файлов
"""

import re
import logging
from pathlib import Path
from typing import List, Dict, Optional
from datetime import datetime

logger = logging.getLogger(__name__)

class LogParser:
    """Парсер лог-файлов для извлечения артефактов"""
    
    # Регулярные выражения для извлечения
    PATTERNS = {
        'ip': r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b',
        'sha256': r'\b[a-fA-F0-9]{64}\b',
        'sha1': r'\b[a-fA-F0-9]{40}\b',
        'md5': r'\b[a-fA-F0-9]{32}\b'
    }
    
    def __init__(self, log_file: str):
        """
        Инициализация парсера
        
        Args:
            log_file: Путь к лог-файлу
        """
        self.log_file = Path(log_file)
        self.artifacts: List[Dict] = []
        
    def validate_file(self) -> bool:
        """Проверяет существование и доступность файла"""
        if not self.log_file.exists():
            logger.error(f"Файл не найден: {self.log_file}")
            return False
        
        if not self.log_file.is_file():
            logger.error(f"Это не файл: {self.log_file}")
            return False
        
        logger.info(f"Файл найден: {self.log_file}")
        return True
    
    def extract_artifacts(self) -> List[Dict]:
        """
        Извлекает IP-адреса и хэши из лог-файла
        
        Returns:
            Список артефактов с метаданными
        """
        if not self.validate_file():
            return []
        
        logger.info("Начало парсинга лог-файла...")
        
        artifacts = []
        seen = set()  # Для удаления дубликатов
        
        try:
            with open(self.log_file, 'r', encoding='utf-8', errors='ignore') as f:
                for line_num, line in enumerate(f, 1):
                    # Извлечение IP
                    for ip in re.findall(self.PATTERNS['ip'], line):
                        key = f"ip:{ip}"
                        if key not in seen:
                            seen.add(key)
                            artifacts.append({
                                'value': ip,
                                'type': 'IP',
                                'line': line_num,
                                'context': line.strip()[:100]
                            })
                    
                    # Извлечение SHA256
                    for sha256 in re.findall(self.PATTERNS['sha256'], line):
                        key = f"sha256:{sha256}"
                        if key not in seen:
                            seen.add(key)
                            artifacts.append({
                                'value': sha256.lower(),
                                'type': 'SHA256',
                                'line': line_num,
                                'context': line.strip()[:100]
                            })
                    
                    # Извлечение MD5 (опционально)
                    for md5 in re.findall(self.PATTERNS['md5'], line):
                        key = f"md5:{md5}"
                        if key not in seen:
                            seen.add(key)
                            artifacts.append({
                                'value': md5.lower(),
                                'type': 'MD5',
                                'line': line_num,
                                'context': line.strip()[:100]
                            })
            
            self.artifacts = artifacts
            logger.info(f"Извлечено артефактов: {len(artifacts)}")
            
        except Exception as e:
            logger.error(f"Ошибка при чтении файла: {e}")
            return []
        
        return artifacts
    
    def get_statistics(self) -> Dict:
        """Возвращает статистику по извлечённым артефактам"""
        stats = {
            'total': len(self.artifacts),
            'ip_count': sum(1 for a in self.artifacts if a['type'] == 'IP'),
            'sha256_count': sum(1 for a in self.artifacts if a['type'] == 'SHA256'),
            'md5_count': sum(1 for a in self.artifacts if a['type'] == 'MD5')
        }
        return stats
    
    def get_unique_values(self) -> Dict[str, List[str]]:
        """Группирует артефакты по типам"""
        grouped = {'IP': [], 'SHA256': [], 'MD5': []}
        for artifact in self.artifacts:
            if artifact['type'] in grouped:
                grouped[artifact['type']].append(artifact['value'])
        return grouped
