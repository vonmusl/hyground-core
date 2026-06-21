package ygg

// discardLogger satisfies core.Logger and drops all output. Yggdrasil logs are
// noisy; callers that want them can supply their own core.Logger.
type discardLogger struct{}

func (discardLogger) Printf(string, ...interface{}) {}
func (discardLogger) Println(...interface{})        {}
func (discardLogger) Infof(string, ...interface{})  {}
func (discardLogger) Infoln(...interface{})         {}
func (discardLogger) Warnf(string, ...interface{})  {}
func (discardLogger) Warnln(...interface{})         {}
func (discardLogger) Errorf(string, ...interface{}) {}
func (discardLogger) Errorln(...interface{})        {}
func (discardLogger) Debugf(string, ...interface{}) {}
func (discardLogger) Debugln(...interface{})        {}
func (discardLogger) Traceln(...interface{})        {}
