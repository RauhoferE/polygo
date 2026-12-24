module example.com/app

go 1.21

require (
	example.com/direct v1.2.0
	example.com/forked v1.0.0
	example.com/local v1.0.0
)

require example.com/indirect v1.1.0 // indirect

replace example.com/forked => example.com/fork v1.0.1

replace example.com/local => ./local
