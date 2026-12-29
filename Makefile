CXX = clang++
CXXFLAGS = -Wall -Wextra -std=c++26 -Isrc -Irc -MMD -MP
LDFLAGS = -pthread

RELEASE_CXXFLAGS = -O3 -DNDEBUG -stdlib=libc++
RELEASE_LDFLAGS = -static -s -fuse-ld=lld -stdlib=libc++ --rtlib=compiler-rt --unwindlib=libunwind -lc++abi

# Main executable files
SRCS = src/resolver.cpp src/Resource_Record.cpp
OBJS = $(SRCS:.cpp=.o)
TARGET = resolver

DEPS = $(OBJS:.o=.d)

# Default test port (can be overridden via CLI)
PORT ?= 53

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CXX) $(CXXFLAGS) $(LDFLAGS) -o $(TARGET) $(OBJS)

release: CXXFLAGS += $(RELEASE_CXXFLAGS)
release: LDFLAGS += $(RELEASE_LDFLAGS)
release: clean $(TARGET)

test:
	dig @127.0.0.1 -p $(PORT) example.com

%.o: %.cpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

-include $(DEPS)

clean:
	rm -f $(OBJS) $(DEPS) $(TARGET)

.PHONY: all release test clean
