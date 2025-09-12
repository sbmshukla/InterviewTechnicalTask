from phishingdetection.exception.exception import CustomException
from phishingdetection.logging.logger import logging
from phishingdetection.components.data_ingestion import DataIngestion
from phishingdetection.components.data_validation import DataValidation
from phishingdetection.components.data_transformation import DataTransformation
from phishingdetection.components.model_trainer import ModelTrainer
from phishingdetection.entity.config_entity import (
    TrainingPipelineConfig, 
    DataIngestionConfig,
    DataValidationConfig,
    DataTransformationConfig,
    ModelTrainerConfig)
from phishingdetection.entity.artifact_entity import (
    DataIngestionArtifacts, 
    DataValidationArtifacts, 
    DataTransformationArtifacts,
    ModelTrainerArtifact
    )
import sys

if __name__=="__main__":
    print("App Started")
    trainingPipelineConfig = TrainingPipelineConfig()

    dataIngestionConfig = DataIngestionConfig(training_pipeline_config=trainingPipelineConfig)
    dataIngestion = DataIngestion(data_ingestion_config=dataIngestionConfig)
    dataingestionartifact : DataIngestionArtifacts = dataIngestion.initiate_data_ingestion()

    logging.info(f"Data Ingestion Status: {True if dataingestionartifact.trained_file_path else False}")

    dataValidationConfig = DataValidationConfig(training_pipeline_config=trainingPipelineConfig)
    dataValidation = DataValidation(data_ingestion_artifact=dataingestionartifact, data_validation_config=dataValidationConfig)
    data_validation_artifacts: DataValidationArtifacts = dataValidation.initiate_data_validation()
    
    logging.info(f"Data Validation Status: {data_validation_artifacts.validation_satus}")

    dataTransformationConfig = DataTransformationConfig(training_pipeline_config=trainingPipelineConfig)
    dataTransformation = DataTransformation(data_validation_artifacts=data_validation_artifacts, data_transformation_config=dataTransformationConfig)
    dataclass_transform_artifacts: DataTransformationArtifacts = dataTransformation.intiate_data_transformation()
    
    logging.info(f"Data Transformation Status: {True if dataclass_transform_artifacts.transformed_object_file_path else False}")

    modelTrainerConfig = ModelTrainerConfig(training_pipeline_config=trainingPipelineConfig)
    modelTrainer = ModelTrainer(model_trainer_config=modelTrainerConfig, data_transformation_artifacts=dataclass_transform_artifacts)
    model_trainer_artifact:ModelTrainerArtifact = modelTrainer.initiate_model_trainer()

    logging.info(f"Model Training Status: {True if model_trainer_artifact.trained_model_file_path else False}")


