package db

import (
	"domain-monitor/internal/logger"
	"domain-monitor/internal/models"

	"go.uber.org/zap"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

var DB *gorm.DB

// InitDB initializes SQLite database connection and runs auto migration
func InitDB(dsn string) error {
	var err error

	// Configure GORM logger to use silent mode or simple logging, 
	// integrating deeply with zap is possible but simple is fine for now
	gormConfig := &gorm.Config{
		Logger: gormlogger.Default.LogMode(gormlogger.Info),
	}

	DB, err = gorm.Open(sqlite.Open(dsn), gormConfig)
	if err != nil {
		logger.Log.Error("failed to connect database", zap.Error(err))
		return err
	}

	logger.Log.Info("connected to sqlite database", zap.String("dsn", dsn))

	// Auto Migrate the schema
	err = DB.AutoMigrate(&models.Domain{}, &models.CheckRecord{})
	if err != nil {
		logger.Log.Error("failed to auto migrate models", zap.Error(err))
		return err
	}

	logger.Log.Info("auto migration completed successfully")
	return nil
}
