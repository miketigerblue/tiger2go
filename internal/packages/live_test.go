package packages

import (
	"context"
	"github.com/stretchr/testify/require"
	"net/http"
	"os"
	"testing"
	"time"
)

func TestEnterprisePublic(t *testing.T) {
	if os.Getenv("CHECK_RELEASE_PROVIDERS") != "on" {
		t.Skip("manual metadata sample")
	}
	c := &http.Client{Timeout: 25 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, x := range []target{{"maven", "org.springframework:spring-core", true}, {"maven", "com.fasterxml.jackson.core:jackson-databind", true}, {"nuget", "microsoft.entityframeworkcore", true}, {"github", "hashicorp/vault", true}} {
		t.Run(x.Name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			b, _, e := get(ctx, c, x.endpoint(), "")
			require.NoError(t, e)
			rows, _, e := x.pages(ctx, c, b, "")
			require.NoError(t, e)
			t.Log("versions", len(rows))
			require.Greater(t, len(rows), 95)
		})
	}
}
