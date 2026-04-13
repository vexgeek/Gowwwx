package config

import (
	"time"

	"github.com/spf13/viper"
)

// Config represents the entire application configuration
type Config struct {
	Server   ServerConfig   `mapstructure:"server"`
	Database DatabaseConfig `mapstructure:"database"`
	Alerting AlertingConfig `mapstructure:"alerting"`
}

// ServerConfig configuration for HTTP server
type ServerConfig struct {
	Port      string `mapstructure:"port"`
	Username  string `mapstructure:"username"`
	Password  string `mapstructure:"password"`
	JWTSecret string `mapstructure:"jwt_secret"`
}

// DatabaseConfig configuration for Database connection
type DatabaseConfig struct {
	DSN string `mapstructure:"dsn"`
}

// AlertingConfig configuration for monitoring rules
type AlertingConfig struct {
	Frequency      time.Duration `mapstructure:"frequency"`
	AlertThreshold int           `mapstructure:"alert_threshold"`
	Timeout        time.Duration `mapstructure:"timeout"`
	WebhookURL     string        `mapstructure:"webhook_url"`
	SMTPHost       string        `mapstructure:"smtp_host"`
	SMTPPort       int           `mapstructure:"smtp_port"`
	SMTPUser       string        `mapstructure:"smtp_user"`
	SMTPPass       string        `mapstructure:"smtp_pass"`
	AlertEmail     string        `mapstructure:"alert_email"`
}

// LoadConfig loads and parses the YAML configuration file from the given path
func LoadConfig(path string) (*Config, error) {
	viper.SetConfigFile(path)
	viper.SetConfigType("yaml")

	// Set default values
	viper.SetDefault("server.port", "8080")
	viper.SetDefault("server.username", "admin")
	viper.SetDefault("server.password", "admin")
	viper.SetDefault("server.jwt_secret", "domain-monitor-super-secret-key")
	viper.SetDefault("database.dsn", "monitor.db")
	viper.SetDefault("alerting.frequency", "60s")
	viper.SetDefault("alerting.alert_threshold", 3)
	viper.SetDefault("alerting.timeout", "10s")
	viper.SetDefault("alerting.webhook_url", "")

	// Read config
	if err := viper.ReadInConfig(); err != nil {
		return nil, err
	}

	// Unmarshal to struct
	var cfg Config
	if err := viper.Unmarshal(&cfg); err != nil {
		return nil, err
	}

	return &cfg, nil
}
