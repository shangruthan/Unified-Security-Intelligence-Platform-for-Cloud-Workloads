#!/usr/bin/env python3
"""
Simple Falco log processor that reads JSON logs and stores them in flat files
"""
import json
import os
import time
from datetime import datetime
from pathlib import Path
import argparse

class FalcoLogProcessor:
    def __init__(self, log_file="/var/log/falco/falco_events.log", output_dir="./logs"):
        self.log_file = log_file
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
        self.processed_lines = 0
        
    def get_daily_log_file(self):
        """Get today's log file path"""
        today = datetime.now().strftime("%Y-%m-%d")
        return self.output_dir / f"falco_alerts_{today}.jsonl"
    
    def process_log_line(self, line):
        """Process a single Falco log line"""
        try:
            # Parse JSON
            log_entry = json.loads(line.strip())
            
            # Add processing timestamp
            log_entry['processed_at'] = datetime.now().isoformat()
            
            # Extract key fields for easier querying
            processed_entry = {
                'timestamp': log_entry.get('time'),
                'rule': log_entry.get('rule'),
                'priority': log_entry.get('priority'),
                'message': log_entry.get('output'),
                'hostname': log_entry.get('hostname'),
                'tags': log_entry.get('tags', []),
                'source': log_entry.get('source'),
                'raw': log_entry
            }
            
            return processed_entry
            
        except json.JSONDecodeError as e:
            print(f"Error parsing JSON: {e}")
            return None
        except Exception as e:
            print(f"Error processing log: {e}")
            return None
    
    def write_to_file(self, entry):
        """Write processed entry to daily log file"""
        daily_file = self.get_daily_log_file()
        
        with open(daily_file, 'a') as f:
            f.write(json.dumps(entry) + '\n')
    
    def tail_log_file(self):
        """Continuously tail the Falco log file"""
        print(f"Starting to monitor: {self.log_file}")
        print(f"Writing processed logs to: {self.output_dir}")
        
        if not os.path.exists(self.log_file):
            print(f"Warning: {self.log_file} does not exist. Waiting for file...")
            while not os.path.exists(self.log_file):
                time.sleep(1)
        
        # Start from end of file
        with open(self.log_file, 'r') as f:
            f.seek(0, 2)  # Go to end of file
            
            while True:
                line = f.readline()
                if line:
                    entry = self.process_log_line(line)
                    if entry:
                        self.write_to_file(entry)
                        self.processed_lines += 1
                        print(f"Processed alert: {entry['rule']} [{entry['priority']}]")
                else:
                    time.sleep(0.1)
    
    def process_existing_logs(self):
        """Process any existing logs in the file"""
        if not os.path.exists(self.log_file):
            print(f"No existing log file found at {self.log_file}")
            return
        
        print("Processing existing logs...")
        with open(self.log_file, 'r') as f:
            for line in f:
                if line.strip():
                    entry = self.process_log_line(line)
                    if entry:
                        self.write_to_file(entry)
                        self.processed_lines += 1
        
        print(f"Processed {self.processed_lines} existing entries")

def main():
    parser = argparse.ArgumentParser(description='Process Falco logs')
    parser.add_argument('--log-file', default='/var/log/falco/falco_events.log',
                      help='Path to Falco log file')
    parser.add_argument('--output-dir', default='./logs',
                      help='Directory to store processed logs')
    parser.add_argument('--process-existing', action='store_true',
                      help='Process existing logs before tailing')
    
    args = parser.parse_args()
    
    processor = FalcoLogProcessor(args.log_file, args.output_dir)
    
    try:
        if args.process_existing:
            processor.process_existing_logs()
        
        processor.tail_log_file()
    except KeyboardInterrupt:
        print(f"\nStopping... Processed {processor.processed_lines} entries")

if __name__ == "__main__":
    main()