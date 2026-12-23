output "alb_dns_name" {
  description = "Public DNS name of the PromptShield Application Load Balancer"
  value       = aws_lb.main.dns_name
}

output "ecr_backend_url" {
  description = "Amazon ECR repository URL for backend images"
  value       = aws_ecr_repository.backend.repository_url
}

output "ecr_frontend_url" {
  description = "Amazon ECR repository URL for frontend images"
  value       = aws_ecr_repository.frontend.repository_url
}

output "ecs_cluster_name" {
  description = "Amazon ECS Fargate cluster name"
  value       = aws_ecs_cluster.main.name
}

output "rds_endpoint" {
  description = "Private RDS PostgreSQL 16 endpoint"
  value       = aws_db_instance.postgres.endpoint
}

output "redis_endpoint" {
  description = "Private ElastiCache Redis 7 endpoint"
  value       = aws_elasticache_cluster.redis.cache_nodes[0].address
}

output "secrets_manager_arn" {
  description = "ARN of AWS Secrets Manager runtime secrets bundle"
  value       = aws_secretsmanager_secret.app_secrets.arn
}
