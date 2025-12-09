import requests

session = requests.Session()   # <-- THIS STORES COOKIES AUTOMATICALLY
BASE_URL = "http://localhost:5000"


def login(email: str, password: str):
    url = f"{BASE_URL}/auth/login"

    data = {
        "email": email,
        "password": password
    }

    response = session.post(url, json=data)

    if response.status_code != 200:
        return {"error": "Login failed", "details": response.text}

    return {
        "message": "Login successful!",
        "cookies": session.cookies.get_dict()  # for debugging
    }
print(login("21f3000476@ds.study.iitm.ac.in",'k'))
