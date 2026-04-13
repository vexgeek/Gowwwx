package main

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"domain-monitor/internal/config"
	"domain-monitor/internal/db"
	"domain-monitor/internal/logger"
	"domain-monitor/internal/scheduler"
	"domain-monitor/internal/web"

	"go.uber.org/zap"
)

func main() {
	// Initialize logger
	logger.InitLogger()
	defer logger.Sync()

	// 获取当前目录，假设在项目根目录运行
	dir, err := os.Getwd()
	if err != nil {
		logger.Log.Fatal("无法获取当前目录", zap.Error(err))
	}
	configPath := dir + "/config.yaml"

	// 加载配置
	cfg, err := config.LoadConfig(configPath)
	if err != nil {
		logger.Log.Fatal("加载配置失败", zap.Error(err))
	}

	// 初始化数据库
	if err := db.InitDB(cfg.Database.DSN); err != nil {
		logger.Log.Fatal("数据库初始化失败", zap.Error(err))
	}

	// 初始化并启动调度器
	sched := scheduler.NewScheduler(cfg)
	sched.Start()

	// 初始化并启动 Web 服务器
	webServer := web.NewServer(":"+cfg.Server.Port, sched, cfg)
	go func() {
		if err := webServer.Start(); err != nil {
			logger.Log.Fatal("Web 服务器启动失败", zap.Error(err))
		}
	}()
	fmt.Printf("🌐 Web 面板已启动，访问地址: http://localhost:%s\n", cfg.Server.Port)

	// 监听退出信号，实现优雅关闭
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	logger.Log.Info("接收到停止信号，正在关闭监控服务...")
	sched.Stop()
	logger.Log.Info("监控服务已安全退出。")
}
