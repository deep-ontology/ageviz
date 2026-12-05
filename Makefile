.PHONY: build run test lint clean docker image run-image

build:
	python3 build_html.py

run: build
	python3 app.py

test:
	python3 -m unittest discover -s tests -v

lint:
	python3 -m py_compile app.py build_html.py

clean:
	rm -rf __pycache__ tests/__pycache__

docker:
	docker build -t ageviz:latest .

image:
	docker build --build-arg AGEVIZ_VERSION=$$(git describe --tags --always --dirty) -t ageviz:latest .

run-image:
	docker run --rm -p 8000:8000 ageviz:latest
