#!/usr/bin/env python3
"""
VirusTotal API Module
Проверка артефактов через VirusTotal API
"""

import requests
import logging
import time
import base64
from typing import Dict, Optional, List
from datetime import datetime

logger = logging.getLogger(__name__)

class VirusTotalChecker:
    """Проверка артефактов через VirusTotal API v3"""
    
    BASE_URL = "https://www.virustotal.com/api/v3"
    
    def __init__(self, api_key: Optional[str] = None, use_mock: bool = False):
        """
        Инициализация checker'а
        
        Args:
            api_key: API-ключ VirusTotal
            use_mock: Использовать mock-режим (без реальных запросов)
        """
        self.api_key = api_key
        self.use_mock = use_mock
        self.session = requests.Session()
        self.session.headers.update({
            'x-apikey': api_key or '',
            'Accept': 'application/json'
        })
        
        # Лимиты API
        self.request_count = 0
        self.last_request_time = 0
        
    def check_ip(self, ip: str) -> Dict:
        """
        Проверяет IP-адрес через VirusTotal
        
        Args:
            ip: IP-адрес для проверки
            
        Returns:
            Результаты проверки
        """
        if self.use_mock:
            return self._mock_result(ip, 'IP')
        
        try:
            endpoint = f"{self.BASE_URL}/ip_addresses/{ip}"
            response = self._make_request('GET', endpoint)
            
            if response and response.status_code == 200:
                data = response.json()
                attrs = data.get('data', {}).get('attributes', {})
                stats = attrs.get('last_analysis_stats', {})
                
                return {
                    'value': ip,
                    'type': 'IP',
                    'malicious': stats.get('malicious', 0),
                    'suspicious': stats.get('suspicious', 0),
                    'harmless': stats.get('harmless', 0),
                    'undetected': stats.get('undetected', 0),
                    'reputation': attrs.get('reputation', 0),
                    'checked': True,
                    'timestamp': datetime.now().isoformat()
                }
            else:
                logger.warning(f"IP {ip} не найден в базе VT")
                return self._empty_result(ip, 'IP')
                
        except Exception as e:
            logger.error(f"Ошибка проверки IP {ip}: {e}")
            return self._error_result(ip, 'IP', str(e))
    
    def check_hash(self, file_hash: str, hash_type: str = 'SHA256') -> Dict:
        """
        Проверяет хэш файла через VirusTotal
        
        Args:
            file_hash: Хэш файла
            hash_type: Тип хэша (SHA256, SHA1, MD5)
            
        Returns:
            Результаты проверки
        """
        if self.use_mock:
            return self._mock_result(file_hash, hash_type)
        
        try:
            endpoint = f"{self.BASE_URL}/files/{file_hash}"
            response = self._make_request('GET', endpoint)
            
            if response and response.status_code == 200:
                data = response.json()
                attrs = data.get('data', {}).get('attributes', {})
                stats = attrs.get('last_analysis_stats', {})
                
                return {
                    'value': file_hash,
                    'type': hash_type,
                    'malicious': stats.get('malicious', 0),
                    'suspicious': stats.get('suspicious', 0),
                    'harmless': stats.get('harmless', 0),
                    'undetected': stats.get('undetected', 0),
                    'sha256': attrs.get('sha256', file_hash),
                    'checked': True,
                    'timestamp': datetime.now().isoformat()
                }
            else:
                logger.warning(f"Хэш {file_hash} не найден в базе VT")
                return self._empty_result(file_hash, hash_type)
                
        except Exception as e:
            logger.error(f"Ошибка проверки хэша {file_hash}: {e}")
            return self._error_result(file_hash, hash_type, str(e))
    
    def check_artifacts(self, artifacts: List[Dict]) -> List[Dict]:
        """
        Проверяет список артефактов
        
        Args:
            artifacts: Список артефактов из парсера
            
        Returns:
            Результаты проверок
        """
        results = []
        total = len(artifacts)
        
        logger.info(f"Начало проверки {total} артефактов через VirusTotal...")
        
        for i, artifact in enumerate(artifacts, 1):
            logger.info(f"[{i}/{total}] Проверка: {artifact['value']} ({artifact['type']})")
            
            if artifact['type'] == 'IP':
                result = self.check_ip(artifact['value'])
            elif artifact['type'] in ('SHA256', 'MD5', 'SHA1'):
                result = self.check_hash(artifact['value'], artifact['type'])
            else:
                result = self._empty_result(artifact['value'], artifact['type'])
            
            # Добавляем контекст из лога
            result['context'] = artifact.get('context', '')
            result['line'] = artifact.get('line', 0)
            
            results.append(result)
            
            # Соблюдаем лимиты API (4 запроса/минуту для бесплатного)
            if not self.use_mock and i < total:
                time.sleep(15)
        
        logger.info(f"Проверка завершена. Обработано: {len(results)}")
        return results
    
    def _make_request(self, method: str, url: str, **kwargs) -> Optional[requests.Response]:
        """Выполняет HTTP-запрос с учётом лимитов"""
        try:
            # Rate limiting
            current_time = time.time()
            if current_time - self.last_request_time < 15:
                time.sleep(15 - (current_time - self.last_request_time))
            
            response = self.session.request(method, url, timeout=30, **kwargs)
            self.last_request_time = time.time()
            self.request_count += 1
            
            return response
            
        except Exception as e:
            logger.error(f"HTTP ошибка: {e}")
            return None
    
    def _mock_result(self, value: str, artifact_type: str) -> Dict:
        """Возвращает mock-результат для тестирования"""
        import random
        
        # Симуляция разных результатов
        malicious = random.choice([0, 0, 0, 1, 2, 5])
        
        return {
            'value': value,
            'type': artifact_type,
            'malicious': malicious,
            'suspicious': random.randint(0, 2) if malicious == 0 else 0,
            'harmless': random.randint(50, 90),
            'undetected': random.randint(5, 20),
            'checked': True,
            'mock': True,
            'timestamp': datetime.now().isoformat()
        }
    
    def _empty_result(self, value: str, artifact_type: str) -> Dict:
        """Пустой результат (не найден в базе)"""
        return {
            'value': value,
            'type': artifact_type,
            'malicious': 0,
            'suspicious': 0,
            'harmless': 0,
            'undetected': 0,
            'checked': False,
            'timestamp': datetime.now().isoformat()
        }
    
    def _error_result(self, value: str, artifact_type: str, error: str) -> Dict:
        """Результат с ошибкой"""
        return {
            'value': value,
            'type': artifact_type,
            'malicious': 0,
            'suspicious': 0,
            'harmless': 0,
            'undetected': 0,
            'checked': False,
            'error': error,
            'timestamp': datetime.now().isoformat()
        }
