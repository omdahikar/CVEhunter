# Makefile for CVEHunterAI

.PHONY: test lint type-check all

all: lint type-check test

lint:
	flake8 src tests

type-check:
	mypy src tests

test:
	pytest tests
