variable "aws_region" {
  description = "AWS region to deploy PromptShield into"
  type        = string
  default     = "ap-northeast-1" # Tokyo (HENNGE region!)
}

variable "project_name" {
  description = "Project prefix for AWS resource names"
  type        = string
  default     = "promptshield"
}

variable "environment" {
  description = "Deployment environment (staging | production)"
  type        = string
  default     = "production"
}

variable "vpc_cidr" {
  description = "CIDR block for the dedicated VPC"
  type        = string
  default     = "10.20.0.0/16"
}

variable "db_username" {
  description = "Master username for RDS PostgreSQL 16"
  type        = string
  default     = "promptshield"
}

variable "db_password" {
  description = "Master password for RDS PostgreSQL 16 (inject via TF_VAR_db_password or Secrets Manager)"
  type        = string
  sensitive   = true
}

variable "jwt_secret_key" {
  description = "48+ byte random secret for signing JWT access tokens"
  type        = string
  sensitive   = true
}

variable "backend_cpu" {
  description = "ECS Fargate CPU units for backend task"
  type        = number
  default     = 512
}

variable "backend_memory" {
  description = "ECS Fargate memory (MiB) for backend task"
  type        = number
  default     = 1024
}

variable "frontend_cpu" {
  description = "ECS Fargate CPU units for frontend task"
  type        = number
  default     = 256
}

variable "frontend_memory" {
  description = "ECS Fargate memory (MiB) for frontend task"
  type        = number
  default     = 512
}

variable "desired_count" {
  description = "Desired task count per ECS service"
  type        = number
  default     = 2
}

variable "cors_origins" {
  description = "Allowed CORS origins JSON array string"
  type        = string
  default     = "[\"http://localhost:3000\"]"
}
