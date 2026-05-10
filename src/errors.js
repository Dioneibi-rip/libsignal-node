// vim: ts=4:sw=4:expandtab

exports.SignalError = class SignalError extends Error {};

exports.UntrustedIdentityKeyError = class UntrustedIdentityKeyError extends exports.SignalError {
    constructor(addr, identityKey) {
        super();
        this.name = 'UntrustedIdentityKeyError';
        this.addr = addr;
        this.identityKey = identityKey;
    }
};

exports.SessionError = class SessionError extends exports.SignalError {
    constructor(message, options = {}) {
        super(message);
        this.name = 'SessionError';
        if (options.code) {
            this.code = options.code;
        }
        if (options.addr) {
            this.addr = options.addr;
        }
        if (options.operation) {
            this.operation = options.operation;
        }
        if (Object.prototype.hasOwnProperty.call(options, 'retryable')) {
            this.retryable = options.retryable;
        }
        if (options.errors) {
            this.errors = options.errors;
        }
    }
};

exports.NoSessionError = class NoSessionError extends exports.SessionError {
    constructor(message, options = {}) {
        super(message, Object.assign({
            code: 'NO_SESSION',
            retryable: true
        }, options));
        this.name = 'NoSessionError';
    }
};

exports.MessageCounterError = class MessageCounterError extends exports.SessionError {
    constructor(message) {
        super(message);
        this.name = 'MessageCounterError';
    }
};

exports.PreKeyError = class PreKeyError extends exports.SessionError {
    constructor(message) {
        super(message);
        this.name = 'PreKeyError';
    }
};
