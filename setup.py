from setuptools import setup, find_packages
import os

def get_version():
    version = {}
    with open("nest/version.py") as fp:
        exec(fp.read(), version)
    return version["__version__"]

setup(
    name="nitk-nest",
    version=get_version(),
    description="Network Stack Tester (NeST) - WireGuard Integration",
    long_description=open("README.md").read(),
    long_description_content_type="text/markdown",
    author="NITK Surathkal",
    packages=find_packages(),
    include_package_data=True,
    install_requires=[
        "numpy",
        "tabulate",
        "jsonpickle",
        "matplotlib",
    ],
    extras_require={
        "test": ["pytest", "pytest-cov"],
    },
    python_requires=">=3.8",
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: GNU General Public License v2 (GPLv2)",
        "Operating System :: POSIX :: Linux",
        "Topic :: System :: Networking",
    ],
)
