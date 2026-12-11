package auth

import (
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type Role string

const (
	RoleDBA       Role = "dba"       // Full access, approve anything
	RoleDeveloper Role = "developer" // Read + low-risk writes
	RoleAIAgent   Role = "ai_agent"  // Read-only by default
	RoleAuditor   Role = "auditor"   // Read-only audit logs
)

var roleHierarchy = map[Role]int{
	RoleDBA:       4,
	RoleDeveloper: 3,
	RoleAIAgent:   2,
	RoleAuditor:   1,
}

type User struct {
	ID       string
	Username string
	Role     Role
	IsAgent  bool
}

type Claims struct {
	UserID   string `json:"user_id"`
	Username string `json:"username"`
	Role     string `json:"role"`
	IsAgent  bool   `json:"is_agent"`
	jwt.RegisteredClaims
}

type Manager struct {
	secret []byte
	expiry time.Duration
}

func NewManager(secret string, expiryHours int) *Manager {
	return &Manager{
		secret: []byte(secret),
		expiry: time.Duration(expiryHours) * time.Hour,
	}
}

func (m *Manager) IssueToken(user *User) (string, error) {
	claims := Claims{
		UserID:   user.ID,
		Username: user.Username,
		Role:     string(user.Role),
		IsAgent:  user.IsAgent,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(m.expiry)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Subject:   user.ID,
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(m.secret)
}

func (m *Manager) ValidateToken(tokenStr string) (*User, error) {
	token, err := jwt.ParseWithClaims(tokenStr, &Claims{}, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return m.secret, nil
	})
	if err != nil {
		return nil, fmt.Errorf("invalid token: %w", err)
	}

	claims, ok := token.Claims.(*Claims)
	if !ok || !token.Valid {
		return nil, errors.New("invalid token claims")
	}

	return &User{
		ID:       claims.UserID,
		Username: claims.Username,
		Role:     Role(claims.Role),
		IsAgent:  claims.IsAgent,
	}, nil
}

func (u *User) CanApprove() bool {
	return u.Role == RoleDBA
}

func (u *User) CanWrite() bool {
	return u.Role == RoleDBA || u.Role == RoleDeveloper
}

func (u *User) CanRead() bool {
	return true // all roles can read
}

func (u *User) CanViewAuditLog() bool {
	return u.Role == RoleDBA || u.Role == RoleAuditor
}

func (u *User) CanRunDestructive() bool {
	return u.Role == RoleDBA
}

func RoleFromString(s string) (Role, error) {
	switch Role(s) {
	case RoleDBA, RoleDeveloper, RoleAIAgent, RoleAuditor:
		return Role(s), nil
	default:
		return "", fmt.Errorf("unknown role: %s", s)
	}
}
