#!/usr/bin/env python3
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Add the ArtexKilla input and filter to a stock T-Pot logstash.conf.

    python3 patch_logstash.py stock-logstash.conf > logstash.conf

Idempotent: a file that already has the ArtexKilla blocks comes out unchanged."""
import re, sys

MARK = "# ArtexKilla (artex_deception)"
INPUT = '''
%s
  file {
    path => ["/data/artexkilla/log/artexkilla.json"]
    codec => json
    type => "ArtexKilla"
  }
''' % MARK
FILTER = '''
%s
  if [type] == "ArtexKilla" {
    date {
      match => [ "timestamp", "ISO8601" ]
    }
    mutate {
      convert => { "src_port" => "integer" "dest_port" => "integer" }
    }
  }
''' % MARK


def patch(text):
    if MARK in text:
        return text
    m_in = re.search(r"^input\s*\{[ \t]*\n", text, re.M)
    m_fi = re.search(r"^filter\s*\{[ \t]*\n", text, re.M)
    if not m_in or not m_fi or m_fi.start() < m_in.start():
        raise ValueError("unexpected logstash.conf layout: need top-level 'input {' then 'filter {'")
    return (text[:m_in.end()] + INPUT + text[m_in.end():m_fi.end()] + FILTER + text[m_fi.end():])


if __name__ == "__main__":
    src = open(sys.argv[1]).read() if len(sys.argv) > 1 else sys.stdin.read()
    sys.stdout.write(patch(src))
