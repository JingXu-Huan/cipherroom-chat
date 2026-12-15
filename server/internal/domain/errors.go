package domain

import (
	"errors"
	"fmt"
	"net/http"
)

const (
	CodeInvalidArgument          = "INVALID_ARGUMENT"
	CodeMessageTooLarge          = "MESSAGE_TOO_LARGE"
	CodeUnsupportedMsgType       = "UNSUPPORTED_MSG_TYPE"
	CodeUnauthorized             = "UNAUTHORIZED"
	CodeInvalidCredentials       = "INVALID_CREDENTIALS"
	CodeUserBanned               = "USER_BANNED"
	CodeGroupBanned              = "GROUP_BANNED"
	CodeForbidden                = "FORBIDDEN"
	CodeNotFriends               = "NOT_FRIENDS"
	CodeKeyNotInitialized        = "KEY_NOT_INITIALIZED"
	CodeNotFound                 = "NOT_FOUND"
	CodeConflict                 = "CONFLICT"
	CodeDuplicateUsername        = "DUPLICATE_USERNAME"
	CodeGroupKeyRotationRequired = "GROUP_KEY_ROTATION_REQUIRED"
	CodeAlreadyFriends           = "ALREADY_FRIENDS"
	CodeAlreadyMember            = "ALREADY_MEMBER"
	CodeRecallWindowExpired      = "RECALL_WINDOW_EXPIRED"
	CodeChallengeRequired        = "CHALLENGE_REQUIRED"
	CodeChallengeInvalid         = "CHALLENGE_INVALID"
	CodeRateLimited              = "RATE_LIMITED"
	CodeInternalError            = "INTERNAL_ERROR"
)

type AppError struct {
	Status  int            `json:"-"`
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Details map[string]any `json:"details,omitempty"`
	Cause   error          `json:"-"`
}

func (e *AppError) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("%s: %s (%v)", e.Code, e.Message, e.Cause)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

func (e *AppError) Unwrap() error {
	return e.Cause
}

func NewAppError(status int, code, message string) *AppError {
	return &AppError{
		Status:  status,
		Code:    code,
		Message: message,
	}
}

func (e *AppError) WithDetails(details map[string]any) *AppError {
	cp := *e
	cp.Details = details
	return &cp
}

func (e *AppError) WithCause(err error) *AppError {
	cp := *e
	cp.Cause = err
	return &cp
}

func AsAppError(err error) (*AppError, bool) {
	var appErr *AppError
	if errors.As(err, &appErr) {
		return appErr, true
	}
	return nil, false
}

// Common error constructors
func ErrInvalidArgument(msg string) *AppError {
	return NewAppError(http.StatusBadRequest, CodeInvalidArgument, msg)
}

func ErrUnauthorized(msg string) *AppError {
	return NewAppError(http.StatusUnauthorized, CodeUnauthorized, msg)
}

func ErrForbidden(msg string) *AppError {
	return NewAppError(http.StatusForbidden, CodeForbidden, msg)
}

func ErrNotFound(msg string) *AppError {
	return NewAppError(http.StatusNotFound, CodeNotFound, msg)
}

func ErrConflict(code, msg string) *AppError {
	return NewAppError(http.StatusConflict, code, msg)
}

func ErrInternal(err error) *AppError {
	return NewAppError(http.StatusInternalServerError, CodeInternalError, "服务器内部错误").WithCause(err)
}
