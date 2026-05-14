CXX = g++
CXXFLAGS = -O2 -std=c++14 -Wno-format -Wno-unused-result

HEADERS = Charon.h Charon_Part.h param.h BOBHash32.h

all: demo

demo: demo.cpp $(HEADERS)
	$(CXX) $(CXXFLAGS) demo.cpp -o demo

clean:
	rm -f demo results.csv

.PHONY: all clean
