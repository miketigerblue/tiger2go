package osv

import (
	"archive/zip"
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAdvisorySizeLimit(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("fixture.json")
	require.NoError(t, err)
	input := []byte(`{"id":"example"}`)
	_, err = w.Write(input)
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	require.NoError(t, err)
	item := zr.File[0]
	rec, raw, err := readAdvisory(item)
	require.NoError(t, err)
	require.Equal(t, "example", rec.ID)
	require.Equal(t, input, raw)
	item.UncompressedSize64 = maxAdvisoryBytes + 1
	_, raw, err = readAdvisory(item)
	require.ErrorContains(t, err, "advisory declares")
	require.Nil(t, raw)
}
