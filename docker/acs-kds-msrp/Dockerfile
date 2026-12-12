FROM python:3.12-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY rcc14_xml.py msrp_protocol.py store.py msrp_focus.py app.py run.py ./

EXPOSE 8443/tcp 2855/tcp

CMD ["python3", "run.py"]
