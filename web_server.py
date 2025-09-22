#!/usr/bin/env python3
"""
Simple web server to display Falco alerts
"""
from flask import Flask, render_template, jsonify, request
import json
import os
from datetime import datetime, timedelta
from pathlib import Path
import glob

app = Flask(__name__)

class LogReader:
    def __init__(self, log_dir="./logs"):
        self.log_dir = Path(log_dir)
    
    def get_log_files(self, days=7):
        """Get log files from the last N days"""
        files = []
        for i in range(days):
            date = (datetime.now() - timedelta(days=i)).strftime("%Y-%m-%d")
            log_file = self.log_dir / f"falco_alerts_{date}.jsonl"
            if log_file.exists():
                files.append(log_file)
        return sorted(files, reverse=True)
    
    def read_logs(self, limit=1000, severity_filter=None, rule_filter=None, 
                  start_time=None, end_time=None):
        """Read and filter logs"""
        logs = []
        log_files = self.get_log_files()
        
        for log_file in log_files:
            try:
                with open(log_file, 'r') as f:
                    for line in f:
                        if line.strip():
                            try:
                                entry = json.loads(line.strip())
                                
                                # Apply filters
                                if severity_filter and entry.get('priority') != severity_filter:
                                    continue
                                
                                if rule_filter and rule_filter.lower() not in entry.get('rule', '').lower():
                                    continue
                                
                                # Parse timestamp for time filtering
                                if start_time or end_time:
                                    try:
                                        log_time = datetime.fromisoformat(
                                            entry.get('timestamp', '').replace('Z', '+00:00')
                                        )
                                        if start_time and log_time < start_time:
                                            continue
                                        if end_time and log_time > end_time:
                                            continue
                                    except:
                                        continue
                                
                                logs.append(entry)
                                
                                if len(logs) >= limit:
                                    return logs
                                    
                            except json.JSONDecodeError:
                                continue
                                
            except IOError:
                continue
        
        return logs
    
    def get_recent_logs(self, limit=100):
        """Get the most recent logs"""
        return self.read_logs(limit=limit)
    
    def get_stats(self):
        """Get basic statistics"""
        logs = self.read_logs(limit=10000)  # Get more for stats
        
        stats = {
            'total_alerts': len(logs),
            'severity_counts': {},
            'rule_counts': {},
            'recent_count': len([l for l in logs[:100]])  # Last 100
        }
        
        for log in logs:
            # Count by severity
            priority = log.get('priority', 'Unknown')
            stats['severity_counts'][priority] = stats['severity_counts'].get(priority, 0) + 1
            
            # Count by rule (top 10)
            rule = log.get('rule', 'Unknown')
            stats['rule_counts'][rule] = stats['rule_counts'].get(rule, 0) + 1
        
        # Keep only top 10 rules
        stats['rule_counts'] = dict(sorted(stats['rule_counts'].items(), 
                                         key=lambda x: x[1], reverse=True)[:10])
        
        return stats

# Initialize log reader
log_reader = LogReader()

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/logs')
def get_logs():
    """API endpoint to get logs with filtering"""
    limit = int(request.args.get('limit', 100))
    severity = request.args.get('severity')
    rule = request.args.get('rule')
    
    logs = log_reader.read_logs(
        limit=limit,
        severity_filter=severity,
        rule_filter=rule
    )
    
    return jsonify(logs)

@app.route('/api/stats')
def get_stats():
    """API endpoint to get statistics"""
    return jsonify(log_reader.get_stats())

@app.route('/api/logs/recent')
def get_recent_logs():
    """Get most recent logs for real-time updates"""
    logs = log_reader.get_recent_logs(limit=50)
    return jsonify(logs)

if __name__ == '__main__':
    # Create templates directory if it doesn't exist
    os.makedirs('templates', exist_ok=True)
    app.run(host='0.0.0.0', port=5000, debug=True)