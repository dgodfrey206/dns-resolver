CXX = clang++
CXXFLAGS = -Wall -Wextra -std=c++26 -Isrc -Irc -MMD -MP
LDFLAGS = -pthread

RELEASE_CXXFLAGS = -O3 -DNDEBUG -stdlib=libc++
RELEASE_LDFLAGS = -static -s -fuse-ld=lld -stdlib=libc++ --rtlib=compiler-rt --unwindlib=libunwind -lc++abi

# Main executable files
SRCS = src/resolver.cpp src/Resource_Record.cpp
OBJS = $(SRCS:.cpp=.o)
TARGET = resolver

# Test executable files
TEST_SRCS = test/test-client.cpp
TEST_OBJS = $(TEST_SRCS:.cpp=.o)
TEST_TARGET = test/test-client

DEPS = $(OBJS:.o=.d) $(TEST_OBJS:.o=.d)

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CXX) $(CXXFLAGS) $(LDFLAGS) -o $(TARGET) $(OBJS)

release: CXXFLAGS += $(RELEASE_CXXFLAGS)
release: LDFLAGS += $(RELEASE_LDFLAGS)
release: clean $(TARGET)

test: $(TEST_TARGET)

$(TEST_TARGET): $(TEST_OBJS)
	$(CXX) $(CXXFLAGS) $(LDFLAGS) -o $(TEST_TARGET) $(TEST_OBJS)

%.o: %.cpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

-include $(DEPS)

clean:
	rm -f $(OBJS) $(TEST_OBJS) $(DEPS) $(TARGET) $(TEST_TARGET)

.PHONY: all release test clean
