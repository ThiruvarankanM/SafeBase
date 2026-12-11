package parser

type RiskLevel int

const (
	RiskLow      RiskLevel = iota // SELECT, basic reads
	RiskMedium                    // UPDATE with WHERE, INSERT large batch
	RiskCritical                  // DELETE, DROP, TRUNCATE, ALTER DROP
)

func (r RiskLevel) String() string {
	switch r {
	case RiskLow:
		return "LOW"
	case RiskMedium:
		return "MEDIUM"
	case RiskCritical:
		return "CRITICAL"
	default:
		return "UNKNOWN"
	}
}

type QueryType int

const (
	QuerySelect QueryType = iota
	QueryInsert
	QueryUpdate
	QueryDelete
	QueryDrop
	QueryTruncate
	QueryAlter
	QueryCreate
	QueryGrant
	QueryRevoke
	QueryOther
)

func (q QueryType) String() string {
	switch q {
	case QuerySelect:
		return "SELECT"
	case QueryInsert:
		return "INSERT"
	case QueryUpdate:
		return "UPDATE"
	case QueryDelete:
		return "DELETE"
	case QueryDrop:
		return "DROP"
	case QueryTruncate:
		return "TRUNCATE"
	case QueryAlter:
		return "ALTER"
	case QueryCreate:
		return "CREATE"
	case QueryGrant:
		return "GRANT"
	case QueryRevoke:
		return "REVOKE"
	default:
		return "OTHER"
	}
}

func (q QueryType) IsDestructive() bool {
	switch q {
	case QueryDelete, QueryDrop, QueryTruncate:
		return true
	case QueryAlter:
		return true
	default:
		return false
	}
}

func (q QueryType) IsWrite() bool {
	switch q {
	case QueryInsert, QueryUpdate, QueryDelete, QueryDrop, QueryTruncate, QueryAlter, QueryCreate, QueryGrant, QueryRevoke:
		return true
	default:
		return false
	}
}

type Classification struct {
	Risk          RiskLevel
	QueryType     QueryType
	SQL           string
	TableNames    []string
	HasWhere      bool
	EstimatedRows int64
	Reason        string
	IsAIAgent     bool
}
