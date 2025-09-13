import re
import socket
import datetime
import requests
import whois
import pandas as pd
from urllib.parse import urlparse
from bs4 import BeautifulSoup
from phishingdetection.utils.ml_utils.model.estimator import NetworkModel
from phishingdetection.utils.main_utils.utils import load_object


class PredictionPipeline:
    def __init__(self):
        self.columns = [
            "having_IP_Address","URL_Length","Shortining_Service","having_At_Symbol",
            "double_slash_redirecting","Prefix_Suffix","having_Sub_Domain","SSLfinal_State",
            "Domain_registeration_length","Favicon","port","HTTPS_token","Request_URL",
            "URL_of_Anchor","Links_in_tags","SFH","Submitting_to_email","Abnormal_URL",
            "Redirect","on_mouseover","RightClick","popUpWidnow","Iframe","age_of_domain",
            "DNSRecord","web_traffic","Page_Rank","Google_Index","Links_pointing_to_page",
            "Statistical_report"
        ]

        # ------------ External API Helpers ------------

    def get_web_traffic(self, domain: str) -> int:
        """
        TODO: Use SimilarWeb/Alexa API.
        Placeholder: returns 1 for now.
        """
        return 1

    def get_page_rank(self, domain: str) -> int:
        """
        TODO: Use Moz/SEMrush API.
        Placeholder: returns 1 for now.
        """
        return 1

    def get_google_index(self, url: str) -> int:
        """
        TODO: Use Google Custom Search API.
        Placeholder: returns 1 for now.
        """
        return 1

    def count_backlinks(self, url: str) -> int:
        """
        TODO: Use Moz/Ahrefs API.
        Placeholder: returns 0 for now.
        """
        return 0

    def extract_features(self, url: str) -> pd.DataFrame:
        features = {}
        parsed = urlparse(url)

        # -------- 1. URL-based features --------
        features["having_IP_Address"] = -1 if re.match(r"^\d+\.\d+\.\d+\.\d+$", parsed.netloc) else 1
        features["URL_Length"] = -1 if len(url) >= 75 else (0 if len(url) >= 54 else 1)
        features["Shortining_Service"] = -1 if re.search(r"bit\.ly|tinyurl|goo\.gl|t\.co|ow\.ly", url) else 1
        features["having_At_Symbol"] = -1 if "@" in url else 1
        features["double_slash_redirecting"] = -1 if url.count("//") > 1 else 1
        features["Prefix_Suffix"] = -1 if "-" in parsed.netloc else 1
        features["having_Sub_Domain"] = -1 if parsed.netloc.count(".") > 3 else (0 if parsed.netloc.count(".") == 3 else 1)

        # -------- 2. SSL / HTTPS check --------
        features["SSLfinal_State"] = 1 if url.startswith("https") else -1

        # -------- 3. WHOIS / Domain-based --------
        try:
            w = whois.whois(parsed.netloc)
            if isinstance(w.creation_date, list):
                creation_date = w.creation_date[0]
            else:
                creation_date = w.creation_date
            if isinstance(w.expiration_date, list):
                expiration_date = w.expiration_date[0]
            else:
                expiration_date = w.expiration_date

            if creation_date and expiration_date:
                age = (datetime.datetime.now() - creation_date).days
                reg_length = (expiration_date - creation_date).days
                features["age_of_domain"] = 1 if age > 180 else -1
                features["Domain_registeration_length"] = 1 if reg_length > 365 else -1
            else:
                features["age_of_domain"] = -1
                features["Domain_registeration_length"] = -1
        except:
            features["age_of_domain"] = -1
            features["Domain_registeration_length"] = -1

        # DNS check
        try:
            socket.gethostbyname(parsed.netloc)
            features["DNSRecord"] = 1
        except:
            features["DNSRecord"] = -1

        # -------- 4. HTML content-based --------
        try:
            r = requests.get(url, timeout=5, headers={"User-Agent": "Mozilla/5.0"})
            soup = BeautifulSoup(r.text, "html.parser")

            features["Favicon"] = 1 if soup.find("link", rel="icon") or soup.find("link", rel="shortcut icon") else -1
            imgs = soup.find_all("img", src=True)[:20]
            features["Request_URL"] = 1 if all(parsed.netloc in urlparse(img["src"]).netloc or img["src"].startswith("/") for img in imgs) else -1

            anchors = soup.find_all("a", href=True)
            if len(anchors) > 0:
                suspicious = sum(parsed.netloc not in a["href"] for a in anchors)
                ratio = suspicious / len(anchors)
                features["URL_of_Anchor"] = -1 if ratio > 0.67 else (0 if ratio > 0.31 else 1)
            else:
                features["URL_of_Anchor"] = 1

            features["Links_in_tags"] = 1 if (soup.find("link") or soup.find("script")) else -1
            forms = soup.find_all("form", action=True)
            features["SFH"] = -1 if any(form["action"] == "" or "about:blank" in form["action"] for form in forms) else 1
            features["Submitting_to_email"] = -1 if any("mailto:" in form["action"] for form in forms) else 1
            features["Iframe"] = -1 if soup.find("iframe") else 1
        except:
            features["Favicon"] = -1
            features["Request_URL"] = -1
            features["URL_of_Anchor"] = -1
            features["Links_in_tags"] = -1
            features["SFH"] = -1
            features["Submitting_to_email"] = -1
            features["Iframe"] = -1

        # -------- 5. Heuristic / placeholder features --------
        features["port"] = 1
        features["HTTPS_token"] = -1 if "https" in parsed.netloc else 1
        features["Abnormal_URL"] = 1
        features["Redirect"] = -1 if "r" in locals() and r.history else 1
        features["on_mouseover"] = 1
        features["RightClick"] = 1
        features["popUpWidnow"] = 1
        features["web_traffic"] = self.get_web_traffic(parsed.netloc)
        features["Page_Rank"] = self.get_page_rank(parsed.netloc)
        features["Google_Index"] = self.get_google_index(url)
        features["Links_pointing_to_page"] = self.count_backlinks(url)
        features["Statistical_report"] = 1

        return pd.DataFrame([features], columns=self.columns)


    def predict(self, inputurl):
        
        inputdf = self.extract_features(inputurl)

        preprocessor = load_object("final_model/preprocessor.pkl")
        final_model = load_object("final_model/model.pkl")

        network_model = NetworkModel(
            preprocessor=preprocessor, model=final_model
        )  # ✅ Fixed typo
        y_pred = network_model.predict(inputdf)

        return y_pred
