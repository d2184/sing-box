package httpclient

import (
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

type fakeInnerTransport struct {
	closed atomic.Int32
}

func (t *fakeInnerTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if t.closed.Load() > 0 {
		return nil, os.ErrClosed
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader("ok")),
		Request:    request,
	}, nil
}

func (t *fakeInnerTransport) CloseIdleConnections() {}

func (t *fakeInnerTransport) Close() error {
	t.closed.Add(1)
	return nil
}

func TestManagedTransportClosePreventsRebuild(t *testing.T) {
	for _, cheapRebuild := range []bool{false, true} {
		name := "lazy"
		if cheapRebuild {
			name = "cheap-rebuild"
		}
		t.Run(name, func(t *testing.T) {
			var (
				access  sync.Mutex
				created []*fakeInnerTransport
			)
			transport := &ManagedTransport{
				cheapRebuild: cheapRebuild,
				factory: func(*versionFallback) (innerTransport, error) {
					inner := &fakeInnerTransport{}
					access.Lock()
					created = append(created, inner)
					access.Unlock()
					return inner, nil
				},
			}
			request, err := http.NewRequest(http.MethodGet, "https://example.com", nil)
			require.NoError(t, err)
			response, err := transport.RoundTrip(request)
			require.NoError(t, err)
			require.NoError(t, response.Body.Close())
			require.Len(t, created, 1)

			require.NoError(t, transport.close())
			require.Equal(t, int32(1), created[0].closed.Load())

			transport.Reset()
			_, err = transport.RoundTrip(request)
			require.ErrorIs(t, err, os.ErrClosed)
			require.Len(t, created, 1)
			require.Equal(t, int32(1), created[0].closed.Load())
		})
	}
}

func TestManagedTransportConcurrentCloseAndUse(t *testing.T) {
	for _, cheapRebuild := range []bool{false, true} {
		name := "lazy"
		if cheapRebuild {
			name = "cheap-rebuild"
		}
		t.Run(name, func(t *testing.T) {
			var (
				access  sync.Mutex
				created []*fakeInnerTransport
			)
			transport := &ManagedTransport{
				cheapRebuild: cheapRebuild,
				factory: func(*versionFallback) (innerTransport, error) {
					inner := &fakeInnerTransport{}
					access.Lock()
					created = append(created, inner)
					access.Unlock()
					return inner, nil
				},
			}
			request, err := http.NewRequest(http.MethodGet, "https://example.com", nil)
			require.NoError(t, err)

			var wg sync.WaitGroup
			for range 8 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for range 50 {
						response, roundTripErr := transport.RoundTrip(request)
						if roundTripErr == nil {
							_ = response.Body.Close()
						}
						transport.Reset()
						transport.CloseIdleConnections()
					}
				}()
			}
			require.NoError(t, transport.close())
			wg.Wait()

			_, err = transport.RoundTrip(request)
			require.ErrorIs(t, err, os.ErrClosed)

			access.Lock()
			defer access.Unlock()
			for _, inner := range created {
				require.Equal(t, int32(1), inner.closed.Load())
			}
		})
	}
}
