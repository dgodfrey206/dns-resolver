CXX = clang++
CXXFLAGS = -Wall -Wextra -std=c++26 -Isrc -Irc -MMD -MP
RELEASE_FLAGS = -O3 -DNDEBUG -static -s -fuse-ld=lld -stdlib=libc++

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
	$(CXX) $(CXXFLAGS) -o $(TARGET) $(OBJS)

release: CXXFLAGS += $(RELEASE_FLAGS)
release: clean $(TARGET)

test: $(TEST_TARGET)

$(TEST_TARGET): $(TEST_OBJS)
	$(CXX) $(CXXFLAGS) -o $(TEST_TARGET) $(TEST_OBJS)

%.o: %.cpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

-include $(DEPS)

clean:
	rm -f $(OBJS) $(TEST_OBJS) $(DEPS) $(TARGET) $(TEST_TARGET)

.PHONY: all release test clean
