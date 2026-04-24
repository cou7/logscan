#!/usr/bin/env python3
"""
Report Generator Module
Генерация отчётов в CSV и JSON форматах
"""

import csv
import json
import logging
from pathlib import Path
from typing import List, Dict, Optional
from datetime import datetime

logger = logging.getLogger(__name__)

class ReportGenerator:
    """Генератор отчётов о проверке артефактов"""
    
    def __init__(self, output_dir: str = "output"):
        """
        Инициализация генератора
        
        Args:
            output_dir: Директория для сохранения отчётов
        """
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
    def generate_csv(self, results: List[Dict], filename: Optional[str] = None) -> str:
        """
        Генерирует CSV отчёт
        
        Args:
            results: Результаты проверок
            filename: Имя файла (автогенерация если None)
            
        Returns:
            Путь к сохранённому файлу
        """
        if not filename:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"logscan_report_{timestamp}.csv"
        
        filepath = self.output_dir / filename
        
        try:
            with open(filepath, 'w', newline='', encoding='utf-8') as f:
                fieldnames = [
                    'value', 'type', 'malicious', 'suspicious', 
                    'harmless', 'undetected', 'checked', 'timestamp', 'context'
                ]
                writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction='ignore')
                
                writer.writeheader()
                writer.writerows(results)
            
            logger.info(f"CSV отчёт сохранён: {filepath}")
            return str(filepath)
            
        except Exception as e:
            logger.error(f"Ошибка сохранения CSV: {e}")
            raise
    
    def generate_json(self, results: List[Dict], filename: Optional[str] = None) -> str:
        """
        Генерирует JSON отчёт
        
        Args:
            results: Результаты проверок
            filename: Имя файла (автогенерация если None)
            
        Returns:
            Путь к сохранённому файлу
        """
        if not filename:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"logscan_report_{timestamp}.json"
        
        filepath = self.output_dir / filename
        
        try:
            report = {
                'metadata': {
                    'generated': datetime.now().isoformat(),
                    'total_artifacts': len(results),
                    'malicious_count': sum(1 for r in results if r.get('malicious', 0) > 0),
                    'suspicious_count': sum(1 for r in results if r.get('suspicious', 0) > 0)
                },
                'results': results
            }
            
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(report, f, ensure_ascii=False, indent=2)
            
            logger.info(f"JSON отчёт сохранён: {filepath}")
            return str(filepath)
            
        except Exception as e:
            logger.error(f"Ошибка сохранения JSON: {e}")
            raise
    
    def generate_summary(self, results: List[Dict]) -> str:
        """
        Генерирует текстовую сводку
        
        Args:
            results: Результаты проверок
            
        Returns:
            Текстовая сводка
        """
        total = len(results)
        malicious = sum(1 for r in results if r.get('malicious', 0) > 0)
        suspicious = sum(1 for r in results if r.get('suspicious', 0) > 0)
        clean = total - malicious - suspicious
        
        summary = f"""
{'='*60}
LOGSCAN SECURITY REPORT SUMMARY
{'='*60}
Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

📊 STATISTICS:
   Total Artifacts: {total}
   🔴 Malicious:    {malicious}
   🟡 Suspicious:   {suspicious}
   ✅ Clean:        {clean}

⚠️  THREAT LEVEL: {'HIGH' if malicious > 5 else 'MEDIUM' if malicious > 0 else 'LOW'}

{'='*60}
"""
        
        if malicious > 0:
            summary += "\n🔴 MALICIOUS ARTIFACTS:\n"
            for r in results:
                if r.get('malicious', 0) > 0:
                    summary += f"   • {r['value']} ({r['type']}) - {r['malicious']} detections\n"
        
        return summary
