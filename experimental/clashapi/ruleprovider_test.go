package clashapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/stretchr/testify/require"
)

type ruleProviderTestRouter struct {
	adapter.Router
	ruleSets   []adapter.RuleSet
	ruleSetMap map[string]adapter.RuleSet
}

func (r *ruleProviderTestRouter) RuleSet(tag string) (adapter.RuleSet, bool) {
	ruleSet, ok := r.ruleSetMap[tag]
	return ruleSet, ok
}

func (r *ruleProviderTestRouter) RuleSets() []adapter.RuleSet {
	return r.ruleSets
}

type stubRuleSet struct {
	adapter.RuleSet
	name      string
	setType   string
	format    string
	ruleCount uint64
	updatedAt time.Time
}

func (s *stubRuleSet) Name() string         { return s.name }
func (s *stubRuleSet) Type() string         { return s.setType }
func (s *stubRuleSet) Format() string       { return s.format }
func (s *stubRuleSet) RuleCount() uint64    { return s.ruleCount }
func (s *stubRuleSet) UpdatedAt() time.Time { return s.updatedAt }

type updatableStubRuleSet struct {
	stubRuleSet
	updateCalls int
	updateErr   error
}

func (s *updatableStubRuleSet) Update() error {
	s.updateCalls++
	return s.updateErr
}

func TestRuleProviderRouter(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 23, 12, 0, 0, 0, time.UTC)
	localSet := &stubRuleSet{
		name:      "local-set",
		setType:   C.RuleSetTypeLocal,
		format:    C.RuleSetFormatSource,
		ruleCount: 3,
		updatedAt: now,
	}
	remoteSet := &updatableStubRuleSet{
		stubRuleSet: stubRuleSet{
			name:      "remote-set",
			setType:   C.RuleSetTypeRemote,
			format:    C.RuleSetFormatBinary,
			ruleCount: 2,
			updatedAt: now,
		},
	}
	router := &ruleProviderTestRouter{
		ruleSets: []adapter.RuleSet{localSet, remoteSet},
		ruleSetMap: map[string]adapter.RuleSet{
			localSet.Name():  localSet,
			remoteSet.Name(): remoteSet,
		},
	}
	handler := ruleProviderRouter(router)

	t.Run("list providers", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))
		require.Equal(t, http.StatusOK, recorder.Code)

		var resp struct {
			Providers map[string]struct {
				Name        string    `json:"name"`
				Type        string    `json:"type"`
				VehicleType string    `json:"vehicleType"`
				Behavior    string    `json:"behavior"`
				RuleCount   uint64    `json:"ruleCount"`
				UpdatedAt   time.Time `json:"updatedAt"`
			} `json:"providers"`
		}
		require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &resp))
		require.Len(t, resp.Providers, 2)

		localInfo := resp.Providers["local-set"]
		require.Equal(t, "local-set", localInfo.Name)
		require.Equal(t, "Rule", localInfo.Type)
		require.Equal(t, "Local", localInfo.VehicleType)
		require.Equal(t, "Source", localInfo.Behavior)
		require.EqualValues(t, 3, localInfo.RuleCount)
		require.True(t, now.Equal(localInfo.UpdatedAt))

		remoteInfo := resp.Providers["remote-set"]
		require.Equal(t, "remote-set", remoteInfo.Name)
		require.Equal(t, "Rule", remoteInfo.Type)
		require.Equal(t, "Remote", remoteInfo.VehicleType)
		require.Equal(t, "Binary", remoteInfo.Behavior)
		require.EqualValues(t, 2, remoteInfo.RuleCount)
	})

	t.Run("get single provider and 404", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/remote-set", nil))
		require.Equal(t, http.StatusOK, recorder.Code)

		var info map[string]any
		require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &info))
		require.Equal(t, "remote-set", info["name"])
		require.Equal(t, "Remote", info["vehicleType"])

		missing := httptest.NewRecorder()
		handler.ServeHTTP(missing, httptest.NewRequest(http.MethodGet, "/missing", nil))
		require.Equal(t, http.StatusNotFound, missing.Code)
	})

	t.Run("update provider", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodPut, "/local-set", nil))
		require.Equal(t, http.StatusNoContent, recorder.Code)

		recorder = httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodPut, "/remote-set", nil))
		require.Equal(t, http.StatusNoContent, recorder.Code)
		require.Equal(t, 1, remoteSet.updateCalls)

		remoteSet.updateErr = E.New("rule-set is updating")
		recorder = httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodPut, "/remote-set", nil))
		require.Equal(t, http.StatusServiceUnavailable, recorder.Code)
		require.Contains(t, recorder.Body.String(), "rule-set is updating")
		require.Equal(t, 2, remoteSet.updateCalls)

		missing := httptest.NewRecorder()
		handler.ServeHTTP(missing, httptest.NewRequest(http.MethodPut, "/missing", nil))
		require.Equal(t, http.StatusNotFound, missing.Code)
	})
}
