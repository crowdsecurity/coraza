// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/collections"
)

type bodyProcessorWrapper = func() plugintypes.BodyProcessor

var processors = map[string]bodyProcessorWrapper{}

// RegisterBodyProcessor registers a body processor
// by name. If the body processor is already registered,
// it will be overwritten
func RegisterBodyProcessor(name string, fn func() plugintypes.BodyProcessor) {
	processors[name] = fn
}

// GetBodyProcessor returns a body processor by name
// If the body processor is not found, it returns an error
func GetBodyProcessor(name string) (plugintypes.BodyProcessor, error) {
	if fn, ok := processors[strings.ToLower(name)]; ok {
		return fn(), nil
	}
	return nil, fmt.Errorf("invalid bodyprocessor %q", name)
}

// requestBody returns the request body for a request body processor.
//
// The transaction reads its body buffer once and stores it in RAW_REQUEST_BODY
// before it calls the processor, so that the variable is populated whether or
// not the processor succeeds. In that case the stored value is returned and
// reader is not read: copying it again would double the memory held per
// request. When a processor is called on its own, with RAW_REQUEST_BODY still
// unset, the body is read from reader and stored in RAW_REQUEST_BODY here.
func requestBody(reader io.Reader, v plugintypes.TransactionVariables) (string, error) {
	if raw := v.RawRequestBody().Get(); raw != "" {
		return raw, nil
	}
	var buf strings.Builder
	if _, err := io.Copy(&buf, reader); err != nil {
		return "", err
	}
	raw := buf.String()
	v.RawRequestBody().(*collections.Single).Set(raw)
	v.RawRequestBodyLength().(*collections.Single).Set(strconv.Itoa(len(raw)))
	return raw, nil
}
