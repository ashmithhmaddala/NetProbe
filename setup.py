#!/usr/bin/env python3
"""
NetProbe - Network Telemetry Analyzer
Setup script for installation
"""

from setuptools import setup, find_packages
import os

# Read README for long description
here = os.path.abspath(os.path.dirname(__file__))
try:
    with open(os.path.join(here, 'README.md'), encoding='utf-8') as f:
        long_description = f.read()
except FileNotFoundError:
    long_description = "Network Telemetry Analyzer for Security Research"

setup(
    name='netprobe',
    version='1.0.0',
    description='Network Telemetry Analyzer for Security Research',
    long_description=long_description,
    long_description_content_type='text/markdown',
    author='Ashmith Maddala',
    author_email='ashmith.maddala@gmail.com',
    url='https://github.com/ashmithhmaddala/NetProbe',
    license='MIT',
    
    # Classifiers for PyPI
    classifiers=[
        'Development Status :: 4 - Beta',
        'Environment :: Console',
        'Intended Audience :: Information Technology',
        'Intended Audience :: System Administrators',
        'Intended Audience :: Developers',
        'License :: OSI Approved :: MIT License',
        'Operating System :: POSIX :: Linux',
        'Operating System :: Microsoft :: Windows',
        'Operating System :: MacOS',
        'Programming Language :: Python :: 3',
        'Programming Language :: Python :: 3.8',
        'Programming Language :: Python :: 3.9',
        'Programming Language :: Python :: 3.10',
        'Programming Language :: Python :: 3.11',
        'Programming Language :: Python :: 3.12',
        'Topic :: Security',
        'Topic :: System :: Networking :: Monitoring',
    ],
    
    # Package configuration
    packages=find_packages(),
    py_modules=['netprobe', 'telemetry_analyzer'],
    
    # Dependencies
    python_requires='>=3.8',
    install_requires=[
        'scapy>=2.5.0',
    ],
    
    # Optional dependencies
    extras_require={
        'dev': [
            'pytest',
            'pytest-cov',
            'black',
            'flake8',
        ],
    },
    
    # Entry points for CLI
    entry_points={
        'console_scripts': [
            'netprobe=netprobe:main',
        ],
    },
    
    # Include non-Python files
    include_package_data=True,
    
    # Keywords for search
    keywords=[
        'network', 'security', 'telemetry', 'dns', 'tunneling',
        'packet-capture', 'scapy', 'threat-detection', 'siem',
        'pentesting', 'kali', 'forensics'
    ],
    
    # Project URLs
    project_urls={
        'Bug Reports': 'https://github.com/ashmithhmaddala/netprobe/issues',
        'Source': 'https://github.com/ashmithhmaddala/netprobe',
        'Documentation': 'https://github.com/ashmithhmaddala/netprobe#readme',
    },
)
