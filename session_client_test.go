package scaleset

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestSessionRequestHandler(t *testing.T, session RunnerScaleSetSession) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		srv := r.Context().Value(ctxKeyServer).(*actionsServer)
		session.MessageQueueURL = srv.URL
		resp, err := json.Marshal(session)
		require.NoError(t, err)
		w.Header().Set("Content-Type", "application/json")
		w.Write(resp)
	}
}

func TestCreateMessageSession(t *testing.T) {
	ctx := context.Background()
	auth := actionsAuth{
		token: "token",
	}

	t.Run("CreateMessageSession unmarshals correctly", func(t *testing.T) {
		runnerScaleSet := RunnerScaleSet{
			ID:            1,
			Name:          "ScaleSet",
			CreatedOn:     time.Date(1, time.January, 1, 0, 0, 0, 0, time.UTC),
			RunnerSetting: RunnerSetting{},
		}

		var handleSessionRequest http.HandlerFunc
		server := newActionsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handleSessionRequest(w, r)
		}))
		want := server.testRunnerScaleSetSession()
		handleSessionRequest = newTestSessionRequestHandler(t, want)

		client, err := newClient(
			testSystemInfo,
			server.configURLForOrg("my-org"),
			auth,
		)
		require.NoError(t, err)

		sessionClient, err := client.MessageSessionClient(ctx, runnerScaleSet.ID, "my-org")
		require.NoError(t, err)

		session := sessionClient.Session()
		require.NotEqual(t, session.SessionID, uuid.Nil)
		assert.Equal(t, want, session)
	})

	t.Run("CreateMessageSession includes actions exception details", func(t *testing.T) {
		owner := "foo"
		runnerScaleSet := RunnerScaleSet{
			ID:            1,
			Name:          "ScaleSet",
			CreatedOn:     time.Date(1, time.January, 1, 0, 0, 0, 0, time.UTC),
			RunnerSetting: RunnerSetting{},
		}

		server := newActionsServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set(headerActionsActivityID, exampleRequestID)
			w.WriteHeader(http.StatusBadRequest)
			resp := []byte(`{"typeName": "CSharpExceptionNameHere","message": "could not do something"}`)
			w.Write(resp)
		}))

		client, err := newClient(
			testSystemInfo,
			server.configURLForOrg("my-org"),
			auth,
		)
		require.NoError(t, err)

		sessionClient, err := client.MessageSessionClient(context.Background(), runnerScaleSet.ID, owner)
		assert.Nil(t, sessionClient)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "status=\"400 Bad Request\"")
		assert.Contains(t, err.Error(), "activity_id=\""+exampleRequestID+"\"")

		var ex actionsExceptionError
		assert.True(t, errors.As(err, &ex))
		assert.Equal(t, "CSharpExceptionNameHere", ex.ExceptionName)
		assert.Equal(t, "could not do something", ex.Message)
	})

	t.Run("CreateMessageSession call is retried the correct amount of times", func(t *testing.T) {
		owner := "foo"
		runnerScaleSet := RunnerScaleSet{
			ID:            1,
			Name:          "ScaleSet",
			CreatedOn:     time.Date(1, time.January, 1, 0, 0, 0, 0, time.UTC),
			RunnerSetting: RunnerSetting{},
		}

		gotRetries := 0
		server := newActionsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			gotRetries++
		}))

		retryMax := 3
		retryWaitMax := 1 * time.Microsecond

		wantRetries := retryMax + 1

		client, err := newClient(
			testSystemInfo,
			server.configURLForOrg("my-org"),
			auth,
			WithRetry(RetryConfig{Max: retryMax, WaitMax: retryWaitMax}),
		)
		require.NoError(t, err)

		_, err = client.MessageSessionClient(
			ctx,
			runnerScaleSet.ID,
			owner,
			WithRetry(RetryConfig{Max: retryMax, WaitMax: retryWaitMax}),
		)
		assert.NotNil(t, err)
		assert.Equalf(t, gotRetries, wantRetries, "CreateMessageSession got unexpected retry count: got=%v, want=%v", gotRetries, wantRetries)
	})
}

func TestDoSessionRequest(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		err  bool
	}{
		{name: "valid session", body: `{"ownerName":"new owner"}`},
		{name: "empty object", body: `{}`},
		{name: "null", body: `null`, err: true},
		{name: "empty body", err: true},
		{name: "truncated JSON", body: `{"ownerName":"new owner",`, err: true},
		{name: "multiple values", body: `{"ownerName":"new owner"} {}`, err: true},
		{name: "trailing garbage", body: `{"ownerName":"new owner"} garbage`, err: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, client := newResponseTestClients(t, httpClientFunc(func(req *http.Request) (*http.Response, error) {
				return newStubResponse(req, http.StatusOK, tc.body), nil
			}))
			original := client.Session()
			target := original
			err := client.doSessionRequest(t.Context(), http.MethodPatch, "/sessions/test", nil, http.StatusOK, &target)
			if tc.err {
				assertResponseError(t, err, http.StatusOK, tc.body)
				assert.Equal(t, original, target)
			} else {
				require.NoError(t, err)
				var want RunnerScaleSetSession
				require.NoError(t, json.Unmarshal([]byte(tc.body), &want))
				assert.Equal(t, want, target)
			}
			assert.Equal(t, original, client.Session())
		})
	}
}

func TestGetMessageBoundsTheLongPoll(t *testing.T) {
	assert.GreaterOrEqual(t, MessagePollTimeout, time.Minute)
	assert.Equal(t, 2*time.Minute, MessagePollTimeout)

	var deadline time.Time
	var hasDeadline bool
	stub := httpClientFunc(func(req *http.Request) (*http.Response, error) {
		deadline, hasDeadline = req.Context().Deadline()
		return newStubResponse(req, http.StatusAccepted, ""), nil
	})

	sessionClient := &MessageSessionClient{
		commonClient: newCommonClient(testSystemInfo, httpClientOption{
			httpClient: stub,
			retry:      RetryConfig{Max: 0},
		}),
	}
	sessionClient.session.Store(&RunnerScaleSetSession{
		MessageQueueURL:         "https://actions.example/queue",
		MessageQueueAccessToken: "token",
	})

	_, err := sessionClient.GetMessage(context.Background(), 0, 1)
	require.NoError(t, err)
	require.True(t, hasDeadline)
	assert.WithinDuration(t, time.Now().Add(MessagePollTimeout), deadline, time.Second)

	t.Run("a sooner parent deadline wins", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()

		_, err := sessionClient.GetMessage(ctx, 0, 1)
		require.NoError(t, err)
		assert.WithinDuration(t, time.Now().Add(time.Second), deadline, 200*time.Millisecond)
	})
}

// TestGetMessageRetriesAStuckPoll covers a poll that hangs: it must time out
// on its own and be retried, not spend the window of every later attempt.
// Three hung attempts take longer than MessagePollTimeout in total, which a
// window shared by the retries would turn into an error that stops the
// listener.
func TestGetMessageRetriesAStalledBody(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int32
		stub := httpClientFunc(func(req *http.Request) (*http.Response, error) {
			if attempts.Add(1) == 1 {
				resp := newStubResponse(req, http.StatusOK, "")
				resp.Body = io.NopCloser(stalledReader{ctx: req.Context()})
				return resp, nil
			}
			return newStubResponse(req, http.StatusAccepted, ""), nil
		})

		sessionClient := &MessageSessionClient{
			commonClient: newCommonClient(testSystemInfo, httpClientOption{
				logger:     slog.New(slog.DiscardHandler),
				httpClient: stub,
				retry:      DefaultRetryConfig(),
			}),
		}
		sessionClient.session.Store(&RunnerScaleSetSession{
			MessageQueueURL:         "https://actions.example/queue",
			MessageQueueAccessToken: "token",
		})

		msg, err := sessionClient.GetMessage(context.Background(), 0, 1)
		require.NoError(t, err)
		assert.Nil(t, msg)
		assert.EqualValues(t, 2, attempts.Load())
	})
}

// stalledReader blocks until ctx is done, like a response body whose
// connection stops sending after the headers.
type stalledReader struct {
	ctx context.Context
}

func (s stalledReader) Read([]byte) (int, error) {
	<-s.ctx.Done()
	return 0, s.ctx.Err()
}

func TestGetMessageHonorsRetryAfterWhenTheBodyFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const retryAfter = 120 * time.Second

		var attempts atomic.Int32
		stub := httpClientFunc(func(req *http.Request) (*http.Response, error) {
			if attempts.Add(1) == 1 {
				resp := newStubResponse(req, http.StatusServiceUnavailable, "")
				resp.Header.Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())))
				resp.Body = io.NopCloser(iotest.ErrReader(errors.New("connection reset")))
				return resp, nil
			}
			return newStubResponse(req, http.StatusAccepted, ""), nil
		})

		sessionClient := &MessageSessionClient{
			commonClient: newCommonClient(testSystemInfo, httpClientOption{
				logger:     slog.New(slog.DiscardHandler),
				httpClient: stub,
				retry:      DefaultRetryConfig(),
			}),
		}
		sessionClient.session.Store(&RunnerScaleSetSession{
			MessageQueueURL:         "https://actions.example/queue",
			MessageQueueAccessToken: "token",
		})

		start := time.Now()
		msg, err := sessionClient.GetMessage(context.Background(), 0, 1)
		require.NoError(t, err)
		assert.Nil(t, msg)
		assert.EqualValues(t, 2, attempts.Load())
		assert.GreaterOrEqual(t, time.Since(start), retryAfter)
	})
}

func TestGetMessageRetriesAStuckPoll(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const hung = 3

		var attempts atomic.Int32
		var deadlines []time.Time
		stub := httpClientFunc(func(req *http.Request) (*http.Response, error) {
			deadline, ok := req.Context().Deadline()
			require.True(t, ok)
			deadlines = append(deadlines, deadline)

			if attempts.Add(1) <= hung {
				<-req.Context().Done()
				return nil, req.Context().Err()
			}
			return newStubResponse(req, http.StatusAccepted, ""), nil
		})

		sessionClient := &MessageSessionClient{
			commonClient: newCommonClient(testSystemInfo, httpClientOption{
				logger:     slog.New(slog.DiscardHandler),
				httpClient: stub,
				retry:      DefaultRetryConfig(),
			}),
		}
		sessionClient.session.Store(&RunnerScaleSetSession{
			MessageQueueURL:         "https://actions.example/queue",
			MessageQueueAccessToken: "token",
		})

		start := time.Now()
		msg, err := sessionClient.GetMessage(context.Background(), 0, 1)
		require.NoError(t, err)
		assert.Nil(t, msg)
		assert.EqualValues(t, hung+1, attempts.Load())
		assert.Greater(t, time.Since(start), hung*MessagePollTimeout)

		require.Len(t, deadlines, hung+1)
		for i := 1; i < len(deadlines); i++ {
			assert.GreaterOrEqual(t, deadlines[i].Sub(deadlines[i-1]), MessagePollTimeout, "attempt %d shares a window", i+1)
		}
	})
}

// pollDeadlineTransport records the client-side deadline of each message-queue
// poll. The first poll is held so a shared timer and a fresh timer disagree.
type pollDeadlineTransport struct {
	base http.RoundTripper
	mu   sync.Mutex
	dls  []time.Time
}

func (p *pollDeadlineTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method == http.MethodGet && (req.URL.Path == "/" || req.URL.Path == "") {
		if dl, ok := req.Context().Deadline(); ok {
			p.mu.Lock()
			first := len(p.dls) == 0
			p.dls = append(p.dls, dl)
			p.mu.Unlock()
			if first {
				time.Sleep(200 * time.Millisecond)
			}
		}
	}
	return p.base.RoundTrip(req)
}

func TestGetMessageRefreshStartsANewPollWindow(t *testing.T) {
	ctx := context.Background()
	auth := actionsAuth{token: "token"}

	var handleSessionRequest http.HandlerFunc
	type state int
	const (
		createSession state = iota
		firstGetMessage
		refreshToken
		secondGetMessage
	)
	currentState := createSession
	server := newActionsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "sessions") && !strings.Contains(r.URL.Path, "/sessions/") {
			require.Equal(t, createSession, currentState)
			handleSessionRequest(w, r)
			currentState = firstGetMessage
			return
		}
		if strings.Contains(r.URL.Path, "/sessions/") {
			require.Equal(t, refreshToken, currentState)
			handleSessionRequest(w, r)
			currentState = secondGetMessage
			return
		}
		if currentState == firstGetMessage {
			w.WriteHeader(http.StatusUnauthorized)
			currentState = refreshToken
			return
		}
		require.Equal(t, secondGetMessage, currentState)
		w.WriteHeader(http.StatusAccepted)
	}))
	handleSessionRequest = newTestSessionRequestHandler(t, server.testRunnerScaleSetSession())

	base := NewHTTPClient(HTTPClientConfig{})
	recorder := &pollDeadlineTransport{base: base.Transport}
	base.Transport = recorder

	client, err := newClient(
		testSystemInfo,
		server.configURLForOrg("my-org"),
		auth,
		WithHTTPClient(base),
	)
	require.NoError(t, err)

	sessionClient, err := client.MessageSessionClient(ctx, 1, "my-org")
	require.NoError(t, err)

	_, err = sessionClient.GetMessage(ctx, 0, 10)
	require.NoError(t, err)

	recorder.mu.Lock()
	deadlines := append([]time.Time(nil), recorder.dls...)
	recorder.mu.Unlock()
	require.Len(t, deadlines, 2)
	// The first poll is held for 200ms. A timer created once in GetMessage would
	// be the same instant on both polls. A timer created in getMessage is later
	// on the retry by about that hold.
	gap := deadlines[1].Sub(deadlines[0])
	assert.Greater(t, gap, 100*time.Millisecond)
	assert.Less(t, gap, 5*time.Second)
}

func TestRefreshWithoutStatisticsKeepsThePreviousOnes(t *testing.T) {
	ctx := context.Background()
	auth := actionsAuth{token: "token"}

	var created, refreshed RunnerScaleSetSession
	server := newActionsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "sessions"):
			newTestSessionRequestHandler(t, created)(w, r)
		case strings.Contains(r.URL.Path, "/sessions/"):
			newTestSessionRequestHandler(t, refreshed)(w, r)
		case r.Header.Get("Authorization") == "Bearer "+refreshed.MessageQueueAccessToken:
			w.WriteHeader(http.StatusAccepted)
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	created = server.testRunnerScaleSetSession()
	created.Statistics = &RunnerScaleSetStatistic{TotalAssignedJobs: 2}
	refreshed = created
	refreshed.MessageQueueAccessToken = "refreshed"
	refreshed.Statistics = nil

	client, err := newClient(testSystemInfo, server.configURLForOrg("my-org"), auth)
	require.NoError(t, err)

	sessionClient, err := client.MessageSessionClient(ctx, 1, "my-org")
	require.NoError(t, err)

	_, err = sessionClient.GetMessage(ctx, 0, 10)
	require.NoError(t, err)

	session := sessionClient.Session()
	assert.Equal(t, refreshed.MessageQueueAccessToken, session.MessageQueueAccessToken)
	assert.Equal(t, created.Statistics, session.Statistics)
}

func TestClientForMessagePoll(t *testing.T) {
	short := &http.Client{Timeout: 30 * time.Second, Transport: http.DefaultTransport}
	lifted, ok := clientForMessagePoll(short).(*http.Client)
	require.True(t, ok)
	assert.Equal(t, 30*time.Second, short.Timeout)
	assert.NotSame(t, short, lifted)
	assert.Equal(t, MessagePollTimeout, lifted.Timeout)
	assert.Same(t, short.Transport, lifted.Transport)

	long := &http.Client{Timeout: DefaultTimeout}
	assert.Same(t, long, clientForMessagePoll(long))

	unlimited := &http.Client{}
	assert.Same(t, unlimited, clientForMessagePoll(unlimited))
}

func TestGetMessage(t *testing.T) {
	ctx := context.Background()
	auth := actionsAuth{
		token: "token",
	}

	runnerScaleSetMessage := &RunnerScaleSetMessage{
		MessageID: 1,
	}

	t.Run("Get Runner Scale Set Message", func(t *testing.T) {
		want := runnerScaleSetMessage
		response := []byte(`{"messageId":1,"messageType":"RunnerScaleSetJobMessages"}`)

		var handleSessionRequest http.HandlerFunc
		s := newActionsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "sessions") {
				handleSessionRequest(w, r)
				return
			}
			w.Write(response)
		}))
		handleSessionRequest = newTestSessionRequestHandler(t, s.testRunnerScaleSetSession())

		client, err := newClient(
			testSystemInfo,
			s.configURLForOrg("my-org"),
			auth,
		)
		require.NoError(t, err)

		sessionClient, err := client.MessageSessionClient(ctx, 1, "my-org")
		require.NoError(t, err)

		got, err := sessionClient.GetMessage(ctx, 0, 10)
		require.NoError(t, err)
		assert.Equal(t, want, got)
	})

	t.Run("GetMessage sets the last message id if not 0", func(t *testing.T) {
		want := runnerScaleSetMessage
		response := []byte(`{"messageId":1,"messageType":"RunnerScaleSetJobMessages"}`)
		var handleSessionRequest http.HandlerFunc
		s := newActionsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "sessions") {
				handleSessionRequest(w, r)
				return
			}
			q := r.URL.Query()
			assert.Equal(t, "1", q.Get("lastMessageId"))
			w.Write(response)
		}))
		handleSessionRequest = newTestSessionRequestHandler(t, s.testRunnerScaleSetSession())

		client, err := newClient(
			testSystemInfo,
			s.configURLForOrg("my-org"),
			auth,
		)
		require.NoError(t, err)

		sessionClient, err := client.MessageSessionClient(ctx, 1, "my-org")
		require.NoError(t, err)

		got, err := sessionClient.GetMessage(ctx, 1, 10)
		require.NoError(t, err)
		assert.Equal(t, want, got)
	})

	t.Run("Default retries on server error", func(t *testing.T) {
		retryMax := 1

		actualRetry := 0
		expectedRetry := retryMax + 1

		var handleSessionRequest http.HandlerFunc
		server := newActionsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "sessions") {
				handleSessionRequest(w, r)
				return
			}
			w.WriteHeader(http.StatusServiceUnavailable)
			actualRetry++
		}))
		handleSessionRequest = newTestSessionRequestHandler(t, server.testRunnerScaleSetSession())

		client, err := newClient(
			testSystemInfo,
			server.configURLForOrg("my-org"),
			auth,
			WithRetry(RetryConfig{Max: retryMax, WaitMax: 1 * time.Millisecond}),
		)
		require.NoError(t, err)

		sessionClient, err := client.MessageSessionClient(
			ctx,
			1,
			"my-org",
			WithRetry(RetryConfig{Max: retryMax, WaitMax: 1 * time.Millisecond}),
		)
		require.NoError(t, err)

		msg, err := sessionClient.GetMessage(ctx, 0, 10)
		assert.Nil(t, msg)
		assert.NotNil(t, err)
		assert.Equalf(t, actualRetry, expectedRetry, "A retry was expected after the first request but got: %v", actualRetry)
	})

	t.Run("Message token expired", func(t *testing.T) {
		var handleSessionRequest http.HandlerFunc
		server := newActionsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// create session
			if strings.HasSuffix(r.URL.Path, "sessions") {
				handleSessionRequest(w, r)
				return
			}
			// refresh
			if strings.Contains(r.URL.Path, "/sessions/") {
				// just set the same session
				handleSessionRequest(w, r)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		}))
		handleSessionRequest = newTestSessionRequestHandler(t, server.testRunnerScaleSetSession())

		client, err := newClient(
			testSystemInfo,
			server.configURLForOrg("my-org"),
			auth,
		)
		require.NoError(t, err)

		sessionClient, err := client.MessageSessionClient(ctx, 1, "my-org")
		require.NoError(t, err)

		msg, err := sessionClient.GetMessage(ctx, 0, 10)
		assert.Nil(t, msg)
		assert.ErrorIs(t, err, MessageQueueTokenExpiredError, "expected error to be MessageQueueTokenExpiredError but got: %v", err)
	})

	t.Run("Message token refreshed", func(t *testing.T) {
		want := runnerScaleSetMessage
		afterRefreshResponse := []byte(`{"messageId":1,"messageType":"RunnerScaleSetJobMessages"}`)
		var handleSessionRequest http.HandlerFunc
		type state int
		const (
			createSession state = iota
			firstGetMessage
			refreshToken
			secondGetMessage
		)
		currentState := createSession
		server := newActionsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// create session
			if strings.HasSuffix(r.URL.Path, "sessions") {
				require.Equal(t, createSession, currentState)
				handleSessionRequest(w, r)
				currentState = firstGetMessage
				return
			}
			// refresh
			if strings.Contains(r.URL.Path, "/sessions/") {
				// just set the same session
				require.Equal(t, refreshToken, currentState)
				handleSessionRequest(w, r)
				currentState = secondGetMessage
				return
			}
			if currentState == firstGetMessage {
				w.WriteHeader(http.StatusUnauthorized)
				currentState = refreshToken
				return
			}
			require.Equal(t, secondGetMessage, currentState)
			w.Write(afterRefreshResponse)
		}))
		handleSessionRequest = newTestSessionRequestHandler(t, server.testRunnerScaleSetSession())

		client, err := newClient(
			testSystemInfo,
			server.configURLForOrg("my-org"),
			auth,
		)
		require.NoError(t, err)

		sessionClient, err := client.MessageSessionClient(ctx, 1, "my-org")
		require.NoError(t, err)

		got, err := sessionClient.GetMessage(ctx, 0, 10)
		require.NoError(t, err)
		assert.Equal(t, want, got)
	})

	t.Run("Concurrent expired token refreshes once", func(t *testing.T) {
		const goroutines = 8

		response := []byte(`{"messageId":1,"messageType":"RunnerScaleSetJobMessages"}`)
		oldToken := "old-message-token"
		newToken := "new-message-token"

		var oldTokenRequests atomic.Int32
		var refreshRequests atomic.Int32
		allowRefresh := make(chan struct{})

		var handleSessionRequest http.HandlerFunc
		server := newActionsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "sessions") {
				handleSessionRequest(w, r)
				return
			}

			if strings.Contains(r.URL.Path, "/sessions/") {
				if refreshRequests.Add(1) == 1 {
					<-allowRefresh
				}
				handleSessionRequest(w, r)
				return
			}

			switch r.Header.Get("Authorization") {
			case "Bearer " + oldToken:
				if oldTokenRequests.Add(1) == goroutines {
					close(allowRefresh)
				}
				w.WriteHeader(http.StatusUnauthorized)
			case "Bearer " + newToken:
				w.Write(response)
			default:
				w.WriteHeader(http.StatusUnauthorized)
			}
		}))

		initialSession := server.testRunnerScaleSetSession()
		initialSession.MessageQueueAccessToken = oldToken
		refreshedSession := server.testRunnerScaleSetSession()
		refreshedSession.SessionID = initialSession.SessionID
		refreshedSession.MessageQueueAccessToken = newToken
		handleSessionRequest = newTestSessionRequestHandler(t, initialSession)

		client, err := newClient(
			testSystemInfo,
			server.configURLForOrg("my-org"),
			auth,
		)
		require.NoError(t, err)

		sessionClient, err := client.MessageSessionClient(ctx, 1, "my-org")
		require.NoError(t, err)
		handleSessionRequest = newTestSessionRequestHandler(t, refreshedSession)

		var wg sync.WaitGroup
		wg.Add(goroutines)
		for i := 0; i < goroutines; i++ {
			go func() {
				defer wg.Done()
				got, err := sessionClient.GetMessage(ctx, 0, 10)
				require.NoError(t, err)
				assert.Equal(t, runnerScaleSetMessage, got)
			}()
		}
		wg.Wait()

		assert.Equal(t, int32(goroutines), oldTokenRequests.Load())
		assert.Equal(t, int32(1), refreshRequests.Load())
	})

	t.Run("Status code not found", func(t *testing.T) {
		var handleSessionRequest http.HandlerFunc
		server := newActionsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "sessions") {
				handleSessionRequest(w, r)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		handleSessionRequest = newTestSessionRequestHandler(t, server.testRunnerScaleSetSession())

		client, err := newClient(
			testSystemInfo,
			server.configURLForOrg("my-org"),
			auth,
		)
		require.NoError(t, err)

		sessionClient, err := client.MessageSessionClient(ctx, 1, "my-org")
		require.NoError(t, err)

		msg, err := sessionClient.GetMessage(ctx, 0, 10)
		assert.Nil(t, msg)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "status=\"404 Not Found\"")
		assert.Contains(t, err.Error(), "unknown error")
	})

	t.Run("Error when Content-Type is text/plain", func(t *testing.T) {
		plainBody := "example plain text error"
		var handleSessionRequest http.HandlerFunc
		server := newActionsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "sessions") {
				handleSessionRequest(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(plainBody))
		}))
		handleSessionRequest = newTestSessionRequestHandler(t, server.testRunnerScaleSetSession())

		client, err := newClient(
			testSystemInfo,
			server.configURLForOrg("my-org"),
			auth,
		)
		require.NoError(t, err)

		sessionClient, err := client.MessageSessionClient(ctx, 1, "my-org")
		require.NoError(t, err)

		msg, err := sessionClient.GetMessage(ctx, 0, 10)
		assert.Nil(t, msg)
		assert.NotNil(t, err)
		assert.Contains(t, err.Error(), "status=\"400 Bad Request\"")
		assert.NotContains(t, err.Error(), plainBody)
		assertResponseError(t, err, http.StatusBadRequest, plainBody)
	})

	t.Run("Capacity error handling", func(t *testing.T) {
		plainBody := "capacity error"
		var handleSessionRequest http.HandlerFunc
		server := newActionsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "sessions") {
				handleSessionRequest(w, r)
				return
			}
			hc := r.Header.Get(HeaderScaleSetMaxCapacity)
			c, err := strconv.Atoi(hc)
			require.NoError(t, err)
			assert.GreaterOrEqual(t, c, 0)
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(plainBody))
		}))
		handleSessionRequest = newTestSessionRequestHandler(t, server.testRunnerScaleSetSession())

		client, err := newClient(
			testSystemInfo,
			server.configURLForOrg("my-org"),
			auth,
		)
		require.NoError(t, err)

		sessionClient, err := client.MessageSessionClient(ctx, 1, "my-org")
		require.NoError(t, err)

		msg, err := sessionClient.GetMessage(ctx, 0, 0)
		assert.Nil(t, msg)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "status=\"400 Bad Request\"")
		assert.NotContains(t, err.Error(), plainBody)
		assertResponseError(t, err, http.StatusBadRequest, plainBody)
	})
}

func TestDeleteMessage(t *testing.T) {
	ctx := context.Background()
	auth := actionsAuth{
		token: "token",
	}

	runnerScaleSetMessage := &RunnerScaleSetMessage{
		MessageID: 1,
	}

	t.Run("Delete existing message", func(t *testing.T) {
		var handleSessionRequest http.HandlerFunc
		server := newActionsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "sessions") {
				handleSessionRequest(w, r)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		handleSessionRequest = newTestSessionRequestHandler(t, server.testRunnerScaleSetSession())

		client, err := newClient(
			testSystemInfo,
			server.configURLForOrg("my-org"),
			auth,
		)
		require.NoError(t, err)

		sessionClient, err := client.MessageSessionClient(ctx, 1, "my-org")
		require.NoError(t, err)

		err = sessionClient.DeleteMessage(ctx, runnerScaleSetMessage.MessageID)
		assert.Nil(t, err)
	})

	t.Run("Message token expired", func(t *testing.T) {
		var handleSessionRequest http.HandlerFunc
		server := newActionsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// create session
			if strings.HasSuffix(r.URL.Path, "sessions") {
				handleSessionRequest(w, r)
				return
			}

			// refresh
			if strings.Contains(r.URL.Path, "/sessions/") {
				// just set the same session
				handleSessionRequest(w, r)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		}))
		handleSessionRequest = newTestSessionRequestHandler(t, server.testRunnerScaleSetSession())

		client, err := newClient(
			testSystemInfo,
			server.configURLForOrg("my-org"),
			auth,
		)
		require.NoError(t, err)

		sessionClient, err := client.MessageSessionClient(ctx, 1, "my-org")
		require.NoError(t, err)

		err = sessionClient.DeleteMessage(ctx, 0)
		require.NotNil(t, err)
		assert.ErrorIs(t, err, MessageQueueTokenExpiredError, "expected error to be MessageQueueTokenExpiredError but got: %v", err)
	})

	t.Run("message token refreshed", func(t *testing.T) {
		type state int
		const (
			createSession state = iota
			firstDeleteMessage
			refreshToken
			secondDeleteMessage
		)
		currentState := createSession

		var handleSessionRequest http.HandlerFunc
		server := newActionsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// create session
			if strings.HasSuffix(r.URL.Path, "sessions") {
				require.Equal(t, createSession, currentState)
				handleSessionRequest(w, r)
				currentState = firstDeleteMessage
				return
			}
			// refresh
			if strings.Contains(r.URL.Path, "/sessions/") {
				// just set the same session
				require.Equal(t, refreshToken, currentState)
				handleSessionRequest(w, r)
				currentState = secondDeleteMessage
				return
			}
			if currentState == firstDeleteMessage {
				w.WriteHeader(http.StatusUnauthorized)
				currentState = refreshToken
				return
			}
			require.Equal(t, secondDeleteMessage, currentState)
			w.WriteHeader(http.StatusNoContent)
		}))
		handleSessionRequest = newTestSessionRequestHandler(t, server.testRunnerScaleSetSession())

		client, err := newClient(
			testSystemInfo,
			server.configURLForOrg("my-org"),
			auth,
		)
		require.NoError(t, err)

		sessionClient, err := client.MessageSessionClient(ctx, 1, "my-org")
		require.NoError(t, err)

		err = sessionClient.DeleteMessage(ctx, 0)
		require.NoError(t, err)
	})

	t.Run("Error when Content-Type is text/plain", func(t *testing.T) {
		plainBody := "example plain text error"
		var handleSessionRequest http.HandlerFunc
		server := newActionsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "sessions") {
				handleSessionRequest(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(plainBody))
		}))
		handleSessionRequest = newTestSessionRequestHandler(t, server.testRunnerScaleSetSession())

		client, err := newClient(
			testSystemInfo,
			server.configURLForOrg("my-org"),
			auth,
		)
		require.NoError(t, err)

		sessionClient, err := client.MessageSessionClient(ctx, 1, "my-org")
		require.NoError(t, err)

		err = sessionClient.DeleteMessage(ctx, runnerScaleSetMessage.MessageID)
		require.NotNil(t, err)
		assert.Contains(t, err.Error(), "status=\"400 Bad Request\"")
		assert.NotContains(t, err.Error(), plainBody)
		assertResponseError(t, err, http.StatusBadRequest, plainBody)
	})

	t.Run("Default retries on server error", func(t *testing.T) {
		actualRetry := 0
		var handleSessionRequest http.HandlerFunc
		server := newActionsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "sessions") {
				handleSessionRequest(w, r)
				return
			}
			w.WriteHeader(http.StatusServiceUnavailable)
			actualRetry++
		}))
		handleSessionRequest = newTestSessionRequestHandler(t, server.testRunnerScaleSetSession())

		retryMax := 1
		client, err := newClient(
			testSystemInfo,
			server.configURLForOrg("my-org"),
			auth,
			WithRetry(RetryConfig{Max: retryMax, WaitMax: 1 * time.Nanosecond}),
		)
		require.NoError(t, err)

		sessionClient, err := client.MessageSessionClient(
			ctx,
			1,
			"my-org",
			WithRetry(RetryConfig{Max: retryMax, WaitMax: 1 * time.Nanosecond}),
		)
		require.NoError(t, err)

		err = sessionClient.DeleteMessage(ctx, runnerScaleSetMessage.MessageID)
		assert.NotNil(t, err)
		expectedRetry := retryMax + 1
		assert.Equalf(t, actualRetry, expectedRetry, "A retry was expected after the first request but got: %v", actualRetry)
	})

	t.Run("No message found", func(t *testing.T) {
		want := (*RunnerScaleSetMessage)(nil)
		rsl, err := json.Marshal(want)
		require.NoError(t, err)

		var handleSessionRequest http.HandlerFunc

		server := newActionsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "sessions") {
				handleSessionRequest(w, r)
				return
			}
			w.Write(rsl)
		}))
		handleSessionRequest = newTestSessionRequestHandler(t, server.testRunnerScaleSetSession())

		client, err := newClient(
			testSystemInfo,
			server.configURLForOrg("my-org"),
			auth,
		)
		require.NoError(t, err)

		sessionClient, err := client.MessageSessionClient(ctx, 1, "my-org")
		require.NoError(t, err)

		err = sessionClient.DeleteMessage(ctx, runnerScaleSetMessage.MessageID+1)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unexpected status code")
	})
}

func TestAcquireJobs(t *testing.T) {
	ctx := context.Background()
	auth := actionsAuth{
		token: "token",
	}

	t.Run("Acquire jobs successfully", func(t *testing.T) {
		requestIDs := []int64{1, 2}
		want := []int64{1, 2}
		response := []byte(`{"count":2,"value":[1,2]}`)

		var handleSessionRequest http.HandlerFunc
		server := newActionsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "acquirejobs") {
				assert.Equal(t, http.MethodPost, r.Method)
				assert.Contains(t, r.URL.Path, "acquirejobs")
				assert.True(t, strings.HasPrefix(r.Header.Get("Authorization"), "Bearer"), "expected Bearer authorization header")

				var gotIDs []int64
				err := json.NewDecoder(r.Body).Decode(&gotIDs)
				require.NoError(t, err)
				assert.Equal(t, requestIDs, gotIDs)

				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				w.Write(response)
				return
			}
			if strings.HasSuffix(r.URL.Path, "sessions") {
				handleSessionRequest(w, r)
				return
			}
			if strings.Contains(r.URL.Path, "/sessions/") {
				handleSessionRequest(w, r)
				return
			}
		}))
		handleSessionRequest = newTestSessionRequestHandler(t, server.testRunnerScaleSetSession())

		client, err := newClient(
			testSystemInfo,
			server.configURLForOrg("my-org"),
			auth,
		)
		require.NoError(t, err)

		sessionClient, err := client.MessageSessionClient(ctx, 1, "my-org")
		require.NoError(t, err)

		got, err := sessionClient.AcquireJobs(ctx, requestIDs)
		require.NoError(t, err)
		assert.Equal(t, want, got)
	})

	t.Run("Message token expired", func(t *testing.T) {
		var handleSessionRequest http.HandlerFunc
		server := newActionsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "acquirejobs") {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			// create session
			if strings.HasSuffix(r.URL.Path, "sessions") {
				handleSessionRequest(w, r)
				return
			}
			// refresh
			if strings.Contains(r.URL.Path, "/sessions/") {
				handleSessionRequest(w, r)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		}))
		handleSessionRequest = newTestSessionRequestHandler(t, server.testRunnerScaleSetSession())

		client, err := newClient(
			testSystemInfo,
			server.configURLForOrg("my-org"),
			auth,
		)
		require.NoError(t, err)

		sessionClient, err := client.MessageSessionClient(ctx, 1, "my-org")
		require.NoError(t, err)

		got, err := sessionClient.AcquireJobs(ctx, []int64{1})
		assert.Nil(t, got)
		assert.ErrorIs(t, err, MessageQueueTokenExpiredError, "expected error to be MessageQueueTokenExpiredError but got: %v", err)
	})

	t.Run("Message token refreshed", func(t *testing.T) {
		want := []int64{1, 2}
		afterRefreshResponse := []byte(`{"count":2,"value":[1,2]}`)

		var handleSessionRequest http.HandlerFunc
		type state int
		const (
			createSession state = iota
			firstAcquire
			refreshToken
			secondAcquire
		)
		currentState := createSession
		server := newActionsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "acquirejobs") {
				if currentState == firstAcquire {
					w.WriteHeader(http.StatusUnauthorized)
					currentState = refreshToken
					return
				}
				require.Equal(t, secondAcquire, currentState)
				w.Header().Set("Content-Type", "application/json")
				w.Write(afterRefreshResponse)
				return
			}
			// create session
			if strings.HasSuffix(r.URL.Path, "sessions") {
				require.Equal(t, createSession, currentState)
				handleSessionRequest(w, r)
				currentState = firstAcquire
				return
			}
			// refresh
			if strings.Contains(r.URL.Path, "/sessions/") {
				require.Equal(t, refreshToken, currentState)
				handleSessionRequest(w, r)
				currentState = secondAcquire
				return
			}
		}))
		handleSessionRequest = newTestSessionRequestHandler(t, server.testRunnerScaleSetSession())

		client, err := newClient(
			testSystemInfo,
			server.configURLForOrg("my-org"),
			auth,
		)
		require.NoError(t, err)

		sessionClient, err := client.MessageSessionClient(ctx, 1, "my-org")
		require.NoError(t, err)

		got, err := sessionClient.AcquireJobs(ctx, []int64{1, 2})
		require.NoError(t, err)
		assert.Equal(t, want, got)
	})

	t.Run("Server error", func(t *testing.T) {
		var handleSessionRequest http.HandlerFunc
		server := newActionsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "acquirejobs") {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			if strings.HasSuffix(r.URL.Path, "sessions") {
				handleSessionRequest(w, r)
				return
			}
			if strings.Contains(r.URL.Path, "/sessions/") {
				handleSessionRequest(w, r)
				return
			}
		}))
		handleSessionRequest = newTestSessionRequestHandler(t, server.testRunnerScaleSetSession())

		retryMax := 1
		client, err := newClient(
			testSystemInfo,
			server.configURLForOrg("my-org"),
			auth,
			WithRetry(RetryConfig{Max: retryMax, WaitMax: 1 * time.Nanosecond}),
		)
		require.NoError(t, err)

		sessionClient, err := client.MessageSessionClient(
			ctx,
			1,
			"my-org",
			WithRetry(RetryConfig{Max: retryMax, WaitMax: 1 * time.Nanosecond}),
		)
		require.NoError(t, err)

		got, err := sessionClient.AcquireJobs(ctx, []int64{1})
		assert.Nil(t, got)
		assert.NotNil(t, err)
	})

	t.Run("Empty request IDs", func(t *testing.T) {
		response := []byte(`{"count":0,"value":[]}`)

		var handleSessionRequest http.HandlerFunc
		server := newActionsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "acquirejobs") {
				assert.Equal(t, http.MethodPost, r.Method)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				w.Write(response)
				return
			}
			if strings.HasSuffix(r.URL.Path, "sessions") {
				handleSessionRequest(w, r)
				return
			}
			if strings.Contains(r.URL.Path, "/sessions/") {
				handleSessionRequest(w, r)
				return
			}
		}))
		handleSessionRequest = newTestSessionRequestHandler(t, server.testRunnerScaleSetSession())

		client, err := newClient(
			testSystemInfo,
			server.configURLForOrg("my-org"),
			auth,
		)
		require.NoError(t, err)

		sessionClient, err := client.MessageSessionClient(ctx, 1, "my-org")
		require.NoError(t, err)

		got, err := sessionClient.AcquireJobs(ctx, []int64{})
		require.NoError(t, err)
		assert.Empty(t, got)
	})
}

// A broker-side session eviction makes every refresh 404 even though the scale
// set still exists and a new session would work. The client must re-create the
// session in place — preserving the caller's message cursor — rather than
// surface a fatal error on every token refresh.
func TestGetMessageSessionRecreate(t *testing.T) {
	ctx := context.Background()
	auth := actionsAuth{token: "token"}
	response := []byte(`{"messageId":7,"messageType":"RunnerScaleSetJobMessages"}`)

	t.Run("refresh 404 recreates the session and the retried get succeeds", func(t *testing.T) {
		var creates, refreshes, gets int
		var lastMessageIDSeen string
		var handleSessionRequest http.HandlerFunc
		s := newActionsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.Contains(r.URL.Path, "/sessions/") && r.Method == http.MethodPatch:
				refreshes++
				w.WriteHeader(http.StatusNotFound)
				w.Write([]byte(`{"typeName":"RunnerAdminException","message":"runner referenced a session ID that doesn't exist in redis"}`))
			case strings.HasSuffix(r.URL.Path, "sessions") && r.Method == http.MethodPost:
				creates++
				handleSessionRequest(w, r)
			default: // message queue GET
				gets++
				if gets == 1 {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				lastMessageIDSeen = r.URL.Query().Get("lastMessageId")
				w.Write(response)
			}
		}))
		handleSessionRequest = newTestSessionRequestHandler(t, s.testRunnerScaleSetSession())

		client, err := newClient(testSystemInfo, s.configURLForOrg("my-org"), auth)
		require.NoError(t, err)
		sessionClient, err := client.MessageSessionClient(ctx, 1, "my-org")
		require.NoError(t, err)
		creates = 0 // ignore the initial session creation

		got, err := sessionClient.GetMessage(ctx, 42, 10)
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, 7, got.MessageID)
		assert.Equal(t, 1, refreshes, "exactly one refresh attempt")
		assert.Equal(t, 1, creates, "exactly one re-create after the 404")
		assert.Equal(t, "42", lastMessageIDSeen, "caller-held cursor must survive re-creation")
	})

	t.Run("non-404 refresh failure does not recreate", func(t *testing.T) {
		var creates int
		var handleSessionRequest http.HandlerFunc
		s := newActionsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.Contains(r.URL.Path, "/sessions/") && r.Method == http.MethodPatch:
				w.WriteHeader(http.StatusInternalServerError)
			case strings.HasSuffix(r.URL.Path, "sessions") && r.Method == http.MethodPost:
				creates++
				handleSessionRequest(w, r)
			default:
				w.WriteHeader(http.StatusUnauthorized)
			}
		}))
		handleSessionRequest = newTestSessionRequestHandler(t, s.testRunnerScaleSetSession())

		client, err := newClient(testSystemInfo, s.configURLForOrg("my-org"), auth)
		require.NoError(t, err)
		sessionClient, err := client.MessageSessionClient(ctx, 1, "my-org")
		require.NoError(t, err)
		creates = 0

		_, err = sessionClient.GetMessage(ctx, 0, 10)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to refresh message session")
		assert.Equal(t, 0, creates, "a 500 on refresh must not trigger re-create")
	})

	t.Run("refresh 404 with failing re-create surfaces both errors", func(t *testing.T) {
		var creates int
		var handleSessionRequest http.HandlerFunc
		s := newActionsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.Contains(r.URL.Path, "/sessions/") && r.Method == http.MethodPatch:
				w.WriteHeader(http.StatusNotFound)
			case strings.HasSuffix(r.URL.Path, "sessions") && r.Method == http.MethodPost:
				creates++
				if creates == 1 {
					handleSessionRequest(w, r)
					return
				}
				w.WriteHeader(http.StatusInternalServerError)
			default:
				w.WriteHeader(http.StatusUnauthorized)
			}
		}))
		handleSessionRequest = newTestSessionRequestHandler(t, s.testRunnerScaleSetSession())

		client, err := newClient(testSystemInfo, s.configURLForOrg("my-org"), auth)
		require.NoError(t, err)
		sessionClient, err := client.MessageSessionClient(ctx, 1, "my-org")
		require.NoError(t, err)

		_, err = sessionClient.GetMessage(ctx, 0, 10)
		require.Error(t, err)
		assert.ErrorIs(t, err, NotFoundError)
		assert.Contains(t, err.Error(), "re-create also failed")
	})
}
