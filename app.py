import sys
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from starlette.responses import RedirectResponse
from fastapi.templating import Jinja2Templates
from uvicorn import run as app_run

from phishingdetection.pipeline.training_pipeline import TrainingPipeline
from phishingdetection.pipeline.prediction_pipeline import PredictionPipeline
from phishingdetection.exception.exception import CustomException
from phishingdetection.logging.logger import logging


# Initialize FastAPI app
app = FastAPI()

# CORS configuration
origins = ["*"]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Template configuration (in case you use HTML rendering later)
templates = Jinja2Templates(directory="./templates")


# Redirect root to Swagger docs
@app.get("/", tags=["authentication"])
async def index():
    return RedirectResponse(url="/docs")


# Training route
@app.get("/train")
async def train_route():
    try:
        train_pipeline = TrainingPipeline()
        train_pipeline.run_pipeline()
        return Response(
            content="Training has been successfully completed", media_type="text/plain"
        )
    except Exception as e:
        raise CustomException(e, sys)


# Prediction route
@app.get("/predict")
async def predict_route(url: str):
    try:
        prediction_pipeline = PredictionPipeline()
        prediction_result = prediction_pipeline.predict(url)[0]

        logging.info("✅ Site Is Safe" if prediction_result == 1 else "⚠️ Site Is Unsafe")

        return Response(
            content="✅ Site Is Safe" if prediction_result == 1 else "⚠️ Site Is Unsafe",
            media_type="text/plain",
        )

    except Exception as e:
        raise CustomException(e, sys)


# Run the app
if __name__ == "__main__":

    app_run(app, host="0.0.0.0", port=8080)
