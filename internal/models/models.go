package models

import (
	"time"

	"gorm.io/gorm"
)

// Domain represents a domain to be monitored
type Domain struct {
	ID            uint           `gorm:"primarykey" json:"id"`
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
	DeletedAt     gorm.DeletedAt `gorm:"index" json:"-"`
	Name          string         `gorm:"uniqueIndex;not null" json:"name"`
	ExpectedMatch string         `gorm:"default:''" json:"expected_match"`
	IsActive      bool           `gorm:"default:true" json:"is_active"`
}

// CheckRecord represents the result of a domain check
type CheckRecord struct {
	ID           uint           `gorm:"primarykey" json:"id"`
	CreatedAt    time.Time      `json:"created_at"`
	UpdatedAt    time.Time      `json:"updated_at"`
	DeletedAt    gorm.DeletedAt `gorm:"index" json:"-"`
	DomainID     uint           `gorm:"index;not null" json:"domain_id"`
	Domain       Domain         `gorm:"foreignKey:DomainID" json:"domain"`
	CheckType    string         `json:"check_type"` // e.g., "HTTP", "SSL", "WHOIS"
	IsUp         bool           `json:"is_up"`
	StatusCode   int            `json:"status_code"`
	ResponseTime time.Duration  `json:"response_time"`
	ErrorMessage string         `json:"error_message"`
}
