// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors

import (
	"io"
	"strconv"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/collections"
	urlutil "github.com/corazawaf/coraza/v3/internal/url"
)

type urlencodedBodyProcessor struct {
}

func (*urlencodedBodyProcessor) ProcessRequest(reader io.Reader, v plugintypes.TransactionVariables, options plugintypes.BodyProcessorOptions) error {
	b, err := requestBody(reader, v)
	if err != nil {
		return err
	}
	// ParseQueryOrdered stops once options.ArgumentLimit pairs have been parsed
	// (see GHSA-3ww9-vw83-9w5x), so the copy below never exceeds the cap.
	pairs, truncated := urlutil.ParseQueryOrdered(b, '&', options.ArgumentLimit)
	argsCol := v.ArgsPost()
	// Add, not Set: ARGS_POST folds key case, so "user" and "User" share an
	// entry and a Set would discard the other's values.
	for _, kv := range pairs {
		argsCol.Add(kv.Key, kv.Value)
		addPHPAlias(argsCol, kv.Key, kv.Value)
	}
	bodyLen := strconv.Itoa(len(b))
	if truncated {
		v.ArgumentsLimitReached().(*collections.Single).Set("1")
	}
	v.RequestBody().(*collections.Single).Set(b)
	v.RequestBodyLength().(*collections.Single).Set(bodyLen)
	return nil
}

// addPHPAlias also files the pair under the name a PHP backend would use.
func addPHPAlias(col collection.Map, key, value string) {
	if alias := urlutil.PHPName(key); alias != "" && alias != key {
		if ac, ok := col.(interface{ AddAlias(key, value string) }); ok {
			ac.AddAlias(alias, value)
		}
	}
}

func (*urlencodedBodyProcessor) ProcessResponse(reader io.Reader, v plugintypes.TransactionVariables, options plugintypes.BodyProcessorOptions) error {
	return nil
}

var (
	_ plugintypes.BodyProcessor = &urlencodedBodyProcessor{}
)

func init() {
	RegisterBodyProcessor("urlencoded", func() plugintypes.BodyProcessor {
		return &urlencodedBodyProcessor{}
	})
}
