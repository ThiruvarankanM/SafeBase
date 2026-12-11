package auth

import (
	"testing"
)

func TestRolePermissions(t *testing.T) {
	tests := []struct {
		role              Role
		canApprove        bool
		canWrite          bool
		canRead           bool
		canViewAudit      bool
		canRunDestructive bool
	}{
		{RoleDBA, true, true, true, true, true},
		{RoleDeveloper, false, true, true, false, false},
		{RoleAIAgent, false, false, true, false, false},
		{RoleAuditor, false, false, true, true, false},
	}

	for _, tt := range tests {
		u := &User{ID: "1", Username: "test", Role: tt.role}
		t.Run(string(tt.role), func(t *testing.T) {
			if u.CanApprove() != tt.canApprove {
				t.Errorf("CanApprove = %v, want %v", u.CanApprove(), tt.canApprove)
			}
			if u.CanWrite() != tt.canWrite {
				t.Errorf("CanWrite = %v, want %v", u.CanWrite(), tt.canWrite)
			}
			if u.CanRead() != tt.canRead {
				t.Errorf("CanRead = %v, want %v", u.CanRead(), tt.canRead)
			}
			if u.CanViewAuditLog() != tt.canViewAudit {
				t.Errorf("CanViewAuditLog = %v, want %v", u.CanViewAuditLog(), tt.canViewAudit)
			}
			if u.CanRunDestructive() != tt.canRunDestructive {
				t.Errorf("CanRunDestructive = %v, want %v", u.CanRunDestructive(), tt.canRunDestructive)
			}
		})
	}
}

func TestJWTRoundTrip(t *testing.T) {
	m := NewManager("test-secret-key", 24)

	user := &User{
		ID:       "user-123",
		Username: "thiru",
		Role:     RoleDeveloper,
		IsAgent:  false,
	}

	token, err := m.IssueToken(user)
	if err != nil {
		t.Fatalf("IssueToken failed: %v", err)
	}
	if token == "" {
		t.Fatal("expected non-empty token")
	}

	parsed, err := m.ValidateToken(token)
	if err != nil {
		t.Fatalf("ValidateToken failed: %v", err)
	}

	if parsed.ID != user.ID {
		t.Errorf("ID = %s, want %s", parsed.ID, user.ID)
	}
	if parsed.Username != user.Username {
		t.Errorf("Username = %s, want %s", parsed.Username, user.Username)
	}
	if parsed.Role != user.Role {
		t.Errorf("Role = %s, want %s", parsed.Role, user.Role)
	}
	if parsed.IsAgent != user.IsAgent {
		t.Errorf("IsAgent = %v, want %v", parsed.IsAgent, user.IsAgent)
	}
}

func TestJWTInvalidToken(t *testing.T) {
	m := NewManager("test-secret", 24)

	_, err := m.ValidateToken("not.a.valid.token")
	if err == nil {
		t.Error("expected error for invalid token")
	}
}

func TestJWTWrongSecret(t *testing.T) {
	m1 := NewManager("secret-one", 24)
	m2 := NewManager("secret-two", 24)

	user := &User{ID: "1", Username: "test", Role: RoleDBA}
	token, _ := m1.IssueToken(user)

	_, err := m2.ValidateToken(token)
	if err == nil {
		t.Error("expected error when validating with wrong secret")
	}
}

func TestRoleFromString(t *testing.T) {
	valid := []string{"dba", "developer", "ai_agent", "auditor"}
	for _, r := range valid {
		if _, err := RoleFromString(r); err != nil {
			t.Errorf("RoleFromString(%s) failed: %v", r, err)
		}
	}

	if _, err := RoleFromString("superadmin"); err == nil {
		t.Error("expected error for unknown role")
	}
}
