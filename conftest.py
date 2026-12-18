"""
Pytest root conftest — adds backend/ to sys.path so all test imports work.
"""
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "backend"))
