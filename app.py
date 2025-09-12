from phishingdetection.exception.exception import CustomException
from phishingdetection.logging.logger import logging
import sys

if __name__=="__main__":
    print("App Started")

    try:
        a = 5/0
    except Exception as e:
        logging.info(e)
        raise CustomException(e, sys)